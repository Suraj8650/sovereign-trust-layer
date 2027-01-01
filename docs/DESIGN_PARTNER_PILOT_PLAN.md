# STL Design-Partner Pilot — Execution Plan

**Objective:** validate whether teams shipping AI agents will adopt and pay for an independent authorization and execution-security layer.

This plan is designed for a zero-budget, founder-led first pilot. It is not evidence that demand has already been validated.

## 1. Ideal first customer

Prioritize an AI implementation studio or B2B agent product team that:
- already ships agents which call APIs, MCP tools, CRMs, email, finance or operations systems;
- has at least one consequential write action;
- currently relies on prompt rules, broad API credentials or custom per-agent approval code;
- can run a synthetic or sandbox workflow without customer personal data;
- has a technical owner who can integrate a gateway and a buyer who owns security/platform risk.

Avoid starting with banks, government, healthcare or production customer data. Procurement and compliance requirements would exceed the current evidence.

## 2. First-wave target accounts

These are research leads, not confirmed prospects or endorsements. Approach them as potential technical design partners; verify the right contact and current fit before outreach.

| Priority | Company | Why it is a plausible fit | Public entry point |
|---|---|---|---|
| 1 | Doomple Technologies (India) | Builds agentic automation across WhatsApp, documents, sales and operations; describes role-based access, action logs and human approval. A delivery partner could embed STL into customer builds. | https://www.doomple.com/services/agentic-ai-automation |
| 2 | Appmetry (India) | Builds agents connected to CRM, ERP, WhatsApp, email and spreadsheets; discusses sensitive-action approval and audit trails. | https://appmetry.com/services/ai-agent-development |
| 3 | Digital is Simple (India) | Offers agent development, model routing and enterprise AI integration; could test a model-neutral action gateway in client projects. | https://digitalissimple.com/ |
| 4 | Xccelera AI | Enterprise agent factory with connectors and an evidence/monitoring agent. Strong technical fit, but likely a strategic integration discussion or competitor comparison rather than the easiest first pilot. | https://www.xccelera.ai/ |
| 5 | Scorchsoft (UK) | Builds agents across business systems and describes explicit permissions, approvals and audit trails; offers short delivery cycles. | https://www.scorchsoft.com/ai-capabilities/ai-agent-development |
| 6 | Nowasys (UK) | Builds governed production agents and describes approved tools, human accountability and monitoring. | https://www.nowasys.com/ai-agents/ |

First contact should focus on the delivery/engineering leader or AI platform/security owner, not generic procurement. Use the existing draft in `docs/DESIGN_PARTNER_OUTREACH.md`.

## 3. Interview plan

Target 15 qualified conversations over 3–4 weeks. Ask for concrete recent examples, not opinions about AI in general.

1. Which agent currently performs a write action in a customer or internal system?
2. What is the most consequential action it can take?
3. How are agent identity and tenant boundaries enforced today?
4. Can an approval be replayed with changed arguments or reused by another agent?
5. How do you revoke an agent or permission while an action is in flight?
6. What happens when an approval or authorization expires?
7. Where are decisions and action payloads audited, and can the evidence be verified?
8. What security review or customer objection has delayed deployment?
9. What have you built internally to solve this, and how much engineering time does it consume?
10. Who owns the budget, and what would have to be true to buy an external layer?

Record the current workaround, incident/near-miss, integration cost, buyer, budget source, deployment constraints and exact next step for each conversation.

## 4. Two-week pilot scope

- One partner team, one synthetic agent, one tenant boundary and one sandbox action.
- Connect one OpenAI-compatible or other model provider through the constrained adapter.
- Keep the action executor simulation-only; use synthetic `.test` identities and no customer data.
- Demonstrate allow, deny, human approval, cross-tenant denial, changed-payload rejection, replay rejection, expiry, revocation and audit verification.
- Measure integration time, policy latency, approval turnaround, false blocks, missed blocks, audit completeness and developer effort.

Do not connect real email, payment, CRM write or production credentials during this first pilot.

## 5. Success and stop criteria

Commercial validation targets:
- 15 qualified interviews;
- at least 5 teams describe a recent, material authorization/approval/audit pain and a current workaround;
- at least 3 agree to a bounded design-partner pilot;
- at least 1 provides a paid pilot commitment, signed LOI with budget/timeline, or documented procurement next step.

Technical pilot pass criteria:
- 100% of defined unauthorized cross-tenant and revoked/expired test actions are blocked;
- zero changed-payload or replayed actions produce a second execution;
- all test decisions have verifiable audit evidence;
- partner can integrate the gateway in no more than two engineering days;
- partner names a clear buyer, deployment requirement and budget path.

Stop or reposition if teams consistently say their existing agent platform already provides equivalent controls, cannot identify a recent pain, or will not pay for an independent layer.

## 6. Commercial packaging to test

Do not lock pricing before interviews. Test three buying preferences:
- hosted gateway per active agent / monthly usage;
- enterprise annual platform licence with tenant and audit controls;
- self-hosted deployment with support and upgrade subscription.

Ask what budget owner and procurement threshold apply. A free pilot is for learning only; it is not proof of willingness to pay.

## 7. Evidence log template

For each conversation, record:
- company, role and date;
- agent/use case and systems touched;
- sensitive action and failure mode;
- current control and workaround;
- urgency (1–5) and consequence;
- buyer and budget source;
- hosting/data-residency requirement;
- pilot interest and named next step;
- willingness-to-pay signal (verbatim, not inferred).

**Do not claim product-market fit, commercial demand or customer validation until the targets above are met with recorded evidence.**
