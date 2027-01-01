# Sovereign Trust — Design Partner Brief

## The problem

AI agents increasingly act through business tools: they create and update records, send messages, change infrastructure, and trigger workflows. A model's own safety instructions are not a reliable authorization boundary. Teams need an independent control point that decides whether a specific agent may perform a specific action against a specific resource.

## The product

**Sovereign Trust is a vendor-neutral authorization boundary for AI-agent actions.**

It is designed to sit between an agent and the tools it can invoke. Rather than trusting an agent's prompt or broad API credential, the gateway evaluates an action request against agent identity, tenant scope, resource-level permissions, risk policy, and human approval requirements.

## The design-partner hypothesis

Our initial wedge is not another general-purpose AI firewall or chatbot. It is **pre-execution authorization with portable, verifiable evidence** for one consequential agent-to-tool workflow.

The intended trust sequence is:

1. Identify the tenant and agent.
2. Check the exact action and resource against scoped permissions.
3. Evaluate risk and policy; fail closed if the policy engine is unavailable or returns an invalid result.
4. Require an authorized human decision for configured high-risk actions.
5. Bind any execution grant to the exact approved request, with a short expiry and one-time/idempotent use.
6. Record evidence linking the identity, request, policy version, approval and execution outcome.

The MISSION 020 implementation now computes a canonical SHA-256 digest over tenant, agent, action, resource, jurisdiction, risk, policy version and action arguments; it stores that digest with the authorization and approval and rechecks the supplied arguments at execution. This is the first request-binding milestone. Human-principal/delegation binding, destination execution receipts and external checkpoint verification remain future work.

The longer-term differentiation hypothesis is a **verifiable authorization chain** that customers can inspect and export independently of the AI model, agent framework or cloud provider.

## What exists today

The current repository and hosted demonstrator include:

- FastAPI gateway and agent identity lifecycle.
- Tenant-scoped credentials and action permissions.
- Allow, deny and human-approval decision flows.
- Short-lived authorization records, idempotency handling and canonical action-digest binding for the current action fields.
- A customer-facing Trust Console and product page.
- Security-focused automated tests; the latest main-branch security workflows passed on 30 December 2026.

## Pilot boundaries — read before agreeing

The current Render staging gateway is a demonstrator, not a production-certified service:

- The isolated staging runtime is configured to use PostgreSQL, and the live PostgreSQL CI suite exercises the gateway API and multi-process authorization/execution races. The adapter still uses a correctness-first transaction-scoped global advisory lock; production throughput has not been established.
- The staging service is on Render's Free plan with one instance. It is not highly available and has no production SLA.
- CI has rehearsed PostgreSQL backup and isolated restore against disposable infrastructure, but the managed staging database's actual backup/PITR retention and restore from a real retained backup have not been verified.
- The current executor is simulation-only. It does not perform live external business actions.
- No independent security assessment, compliance certification, or customer production usage has been established.
- The public product page is static. The separate customer control-plane code foundation is not deployed as a configured public self-service SaaS onboarding and billing service.

**Do not send production credentials, customer personal data, regulated data, or real business secrets to the current demonstrator.**

## The design-partner pilot

We are seeking a small number of technical teams that already run AI agents with permission to change business state.

A proposed two-week, no-charge design-partner pilot would use one agent, one tool integration and one customer-approved sandbox workflow. We would begin in observe/simulate mode and test allow, deny, approval-required, approval/rejection, replay resistance, revocation and audit evidence before considering any live action. No feature is priced until the partner confirms which outcome is valuable and which deployment model they would adopt.

Together, we would measure:

- Time and effort to integrate the gateway.
- Decision latency and availability.
- Correct blocks, false blocks and missed blocks.
- Whether approval is bound to the exact requested action.
- Whether the audit evidence answers the customer's security and operations questions.

No live irreversible action is included in the initial pilot.

## Who should talk to us

Founders, CTOs, engineering/platform leads and security leads at B2B SaaS companies, AI implementation firms and software teams that have agents calling APIs, MCP tools or internal business systems.

## The ask

Bring one real example of an agent action that would be costly, risky or difficult to explain if it happened without authorization. We will map the current control gap and decide together whether a sandbox pilot is worthwhile.

**This is a design-partner invitation, not a claim that the product is production-ready or that the proposed differentiation is already proven.**
