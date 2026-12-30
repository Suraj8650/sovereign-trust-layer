# Sovereign Trust — Market Validation Sprint

**Decision:** run a focused 30-day customer-validation sprint before expanding the product. The market category is real, but Sovereign Trust has not yet demonstrated product-market fit. Do not interpret industry reports, GitHub stars, passing tests, or a live Render URL as customer demand.

**Research date:** 30 December 2026.

## 1. What we are validating

The hypothesis is that teams deploying AI agents need a control point that authorizes each consequential tool action before execution, using:

1. A distinct agent identity and tenant boundary.
2. Action- and resource-scoped permissions.
3. Risk-based allow / deny / human-approval decisions.
4. An auditable record linking the request, policy decision, approver and outcome.

The narrow first product is **pre-execution authorization for one real agent-to-tool workflow**, not a general AI chatbot, AI firewall, DLP suite, or complete enterprise governance platform.

## 2. What is actually built today

The repository README describes the current hosted baseline as a demonstrator / controlled-pilot foundation, not production-certified.

Verified current capabilities in the demonstrator include:
- FastAPI gateway and agent identity lifecycle.
- Tenant-scoped credentials and action permissions.
- Allow, deny and human-approval decisions.
- Separate approval decision flow.
- Metadata-oriented audit records.
- A Trust Console served by the gateway.
- A simulation-only executor.

Important limitations:
- The current executor is simulation-only; no live external business action is claimed.
- The deployed primary gateway has not completed the PostgreSQL runtime cutover. Its Render environment does not currently have `GATEWAY_DATABASE_URL`.
- The PostgreSQL runtime work is still in draft/stacked pull requests and is not a production database migration.
- No real customer, paid pilot, usage evidence, independent security review, or compliance certification has been verified.
- The separate legacy Render gateway and the standalone console site are not the primary release target. The primary target is the Render service **sovereign-trust-GATEWAY**, deploying GitHub `main`.

## 3. Market signals — evidence, not proof of our demand

- The Cloud Security Alliance's 2026 autonomous-agent security research reports that 40% of surveyed organizations already had agents in production and another 31% were running pilots or tests. It also reports low confidence in existing IAM for agent identities and gaps in agent inventory and traceability.
  - Source: https://next.cloudsecurityalliance.org/artifacts/securing-autonomous-ai-agents
- McKinsey's March 2026 analysis of enterprise cybersecurity buyers says agent adoption is expected to increase, more than 75% of respondents seek protection against AI input manipulation, and respondents see needs around runtime enforcement, identity, traceability and audit.
  - Source: https://www.mckinsey.com/capabilities/risk-and-resilience/our-insights/securing-the-agentic-enterprise-opportunities-for-cybersecurity-providers

These reports support the existence of a category-level problem. They do **not** prove that a startup buyer will choose or pay for Sovereign Trust.

## 4. Competitive reality

The basic proposition overlaps with existing vendors and platforms:

| Competitor / platform | Publicly described overlap |
|---|---|
| HYPR AgentPass | Agent identity, gateway enforcement, scoped policy, human supervision and audit |
| Google Cloud Agent Gateway ecosystem | Governed agent traffic and integrations with identity / security providers |
| Ory Agent Security | Agent identity, fine-grained authorization, MCP governance and audit/observability |
| ManageEngine SecureAI | MCP gateway activity, policy decisions, agent identity and audit trails |

References:
- HYPR AgentPass: https://docs.hypr.com/docs/agentpass/intro-agentpass/
- Google Cloud Agent Gateway ecosystem: https://cloud.google.com/blog/products/identity-security/introducing-agent-gateway-isv-ecosystem-for-security-and-governance
- Ory Agent Security: https://www.ory.com/learn/agentic-ai-security
- ManageEngine SecureAI: https://www.manageengine.com/eu/secure-ai/ai-agent-governance/ai-agent-accountability.html

**Implication:** “we have agent identity + approvals + audit” is not enough differentiation. A plausible wedge to test is a lightweight, vendor-neutral, deployable authorization gateway for teams that need exact action-level control and portable evidence without buying a broad enterprise security suite. This positioning is a hypothesis, not a proven moat.

## 5. First customer profile

Start with one narrow buyer group:
- B2B SaaS companies, AI implementation consultancies, or software teams with agents already calling business tools.
- Roughly 5–100 employees as an initial prospecting filter, not a hard product limit.
- At least one agent that can create, update, send, provision, delete, or otherwise change business state.
- A technical buyer: founder, CTO, head of engineering, platform lead, or security lead.

Avoid starting with governments or large banks: their procurement, certifications, deployment and legal requirements are likely too heavy for the current demonstrator.

## 6. Customer discovery questions

Do not pitch first. Ask for concrete examples:

1. Which AI agents are running today, and what tools can they call?
2. Which actions could cause financial, customer, security, or operational harm?
3. What currently stops an agent from doing an unauthorized action?
4. Have you had an agent make an unwanted or difficult-to-explain change? What happened?
5. Who owns the risk and who would approve a control like this?
6. How are agent identities, credentials, permissions and approvals managed now?
7. What would have to integrate first: MCP, REST APIs, GitHub, Slack, CRM, cloud infrastructure, or something else?
8. What evidence would your security or audit team need after a blocked or approved action?
9. Would you run a two-week test on a synthetic or sandbox workflow? What would prevent that?
10. If the test worked, who controls the budget and what would a paid pilot need to prove?

Record the exact problem, existing workaround, urgency, buyer, integration, and next commitment. Do not count compliments as validation.

## 7. Pilot offer

Offer a narrowly scoped, two-week design-partner pilot:
- One agent and one tool/action workflow.
- Synthetic or customer-approved sandbox data only.
- Observe / simulate first; no live irreversible side effects.
- Demonstrate allow, deny, approval-required, approval/rejection, idempotency and audit evidence.
- Capture integration effort, latency, false blocks, missed blocks and operator effort.
- No claim of DPDP/GDPR certification, production readiness, or protection against every prompt-injection or agent threat.

The pilot should test whether the gateway solves a costly problem—not whether a prospect likes the dashboard.

## 8. Go / no-go criteria

These are internal decision thresholds for this sprint, not external industry benchmarks.

**Continue and invest in the next integration only if, within 30 days:**
- At least 15 discovery conversations are completed across at least 10 relevant teams.
- At least 5 describe a repeated, urgent agent-action control problem and an existing workaround.
- At least 3 agree to a specific technical pilot with a named workflow and owner.
- At least 2 actually use the pilot weekly for two consecutive weeks.
- At least 1 offers a paid pilot, purchase order, or written letter of intent with a named budget owner and concrete success criteria.

**Stop or reposition** if fewer than 3 of 15 have an urgent problem, or no one commits to a real pilot after 15 qualified conversations. Do not respond to weak demand by adding more generic features.

## 9. Build order after the evidence

If the pilot thresholds are met, prioritize in this order:
1. One real MCP or REST tool integration with an enforced pre-execution decision.
2. Request-bound, short-lived execution grants so approval cannot be reused for a different action.
3. Real tenant-scoped PostgreSQL persistence, additive migration, backup/restore rehearsal and verified audit integrity.
4. Customer onboarding, credential rotation/revocation, audit export and operational monitoring.
5. Independent security review and load/concurrency testing before any production claims.

Do not build a large connector catalogue, billing system, or broad enterprise console before the first workflow proves value.

## 10. Decision

**Worth a disciplined validation sprint; not yet worth an open-ended platform build.** The market signal is positive, the competition is strong, and our own customer evidence is currently zero. The next milestone is not another architecture branch: it is three concrete design-partner commitments and one real workflow that customers agree is worth paying to control.
