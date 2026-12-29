# Sovereign Trust — SaaS launch scope

## Product
A multi-tenant AI-agent security and control gateway. Customer agents call Sovereign Trust before taking governed actions. The gateway evaluates identity, tenant scope, action/resource permissions, risk policy and human approval; records decision metadata; and only passes approved actions to a configured executor.

## Customer-facing plans (initial pricing hypotheses; validate with pilots)
- Developer: ₹999/month — one workspace, limited agents and monthly authorization volume, console and API access.
- Startup: ₹4,999/month — team workspace, higher agent/action limits, approval workflows and audit export.
- Business: ₹24,999/month — larger limits, policy controls, team approvers and operational support.
- Enterprise: negotiated — deployment/security review, custom limits and contract requirements.

Prices are proposals, not live offers. Do not charge customers until plan enforcement, payment processing, refunds/cancellation, tax/invoice handling and support are implemented and tested.

## Release gates — no false production claims
1. **Customer accounts:** email verification, secure password/auth flow, tenant/workspace creation, recovery, session revocation and abuse protection.
2. **Tenant isolation:** every identity, permission, approval, execution and audit read/write scoped by authenticated tenant; automated cross-tenant negative tests.
3. **Credential lifecycle:** hashed or one-time displayed API secrets, rotation/revocation, least privilege, rate limits and safe secret storage.
4. **Persistence:** complete PostgreSQL runtime cutover for all transactional paths; additive migrations, backups/restore and connection security. Verify with dedicated managed DB before hosted customer data.
5. **Authorization & approvals:** fail-closed policy evaluation, approval identity and expiry, replay protection, idempotency, and clear separation between approval and execution.
6. **Execution integrations:** adapter-based real tools with explicit allowlists, scoped credentials, dry-run mode, timeout/retry policy and audit outcomes. Keep mock executor labeled as demo.
7. **Audit:** append-only/tamper-evident decision and execution ledger, integrity verification, export and retention controls; never log secrets or unnecessary prompt content.
8. **Billing:** Stripe or another supported provider checkout, signed webhook handling, subscription state persistence, plan limits, cancellation and failed-payment handling. Do not trust client-side payment status.
9. **Console:** customer onboarding, keys/agents, policy setup, approval queue, activity/audit view, usage and subscription management, accessible mobile UX.
10. **Operations/security:** TLS, managed secrets, monitoring/alerts, rate limiting, dependency scanning, threat model, security tests, load tests, incident/backup runbooks and independent review.
11. **Legal/product claims:** privacy notice, terms, DPA where needed, retention/deletion process, support/contact details. Jurisdiction selectors are policy inputs—not a legal compliance certification.
12. **Pilot proof:** onboarding walkthrough, API quickstart/SDK examples, synthetic demo, customer feedback and documented support path.

## Current verified baseline (2026-12-29)
- GitHub main and Render service `sovereign-trust-GATEWAY` exist; Render auto-deploys main from the repository Dockerfile.
- Current README describes the app as demonstrator / controlled-pilot foundation, not production-certified.
- Current executor is simulation-only; current main app includes SQLite-backed persistence and mock AI in the demo stack.
- PostgreSQL runtime/audit work is in draft PRs, including PR #24 (83 files changed, draft and conflicted). It has not been merged or verified as a complete runtime cutover.
- No verified Neon database connection or payment provider configuration is currently confirmed.

## Customer launch rule
A release may be called paid SaaS only after account signup, tenant isolation, persistent production database, plan enforcement, payment webhook verification, controlled execution, audit integrity and hosted end-to-end tests pass. Until then, offer only a clearly labeled controlled pilot using synthetic or customer-approved test data and no unsupported compliance promises.
