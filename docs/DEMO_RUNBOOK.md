# Sovereign Trust — Technical Demo Runbook

## Demo objective

Show that a tenant API key alone is not enough to authorize an AI-agent action. The caller must also prove the registered agent identity. The gateway checks the action permission, asks for human approval when required, and only then accepts an execution request.

This runbook describes the controlled demonstrator after the combined purpose-bound authorization and delegated-authority release was deployed to staging on 2 January 2027.

## Safety boundary

- Use synthetic records such as `invoice-123`.
- Use demo credentials only; never paste a real customer secret into a public demo.
- The executor is simulation-only. No email, payment, CRM update, cloud change or other external side effect is performed.
- The hosted Render instance is a demonstration environment, not a production customer-data environment.
- Do not claim PostgreSQL runtime, high availability, compliance certification or independent security certification.



## Current staging pilot setup (2 January 2027)

- Console: https://sovereign-trust-layer-1.onrender.com/?v=20270102-gold-spectrum
- Gateway API: https://sovereign-staging-gateway-xv6n.onrender.com
- The console's default gateway URL is the staging gateway. Confirm it before connecting.
- The dedicated staging gateway now runs purpose-bound authorization and bounded delegation. Its startup logs confirm PostgreSQL migrations 005 and 006 were applied, OPA became healthy, and the gateway passed `/ready`.
- The hosted executor remains simulation-only. Use synthetic data only.

### Provision a fresh synthetic pilot tenant

Only the platform operator should do this step. The master key is a privileged secret; read it from the approved secret store or Render environment, never paste it into chat, source control, screenshots, or the browser console.

```sh
curl -X POST "https://sovereign-staging-gateway-xv6n.onrender.com/v1/control/tenants" \
  -H "X-Master-Key: $MASTER_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "pilot-demo",
    "display_name": "Synthetic Design Partner",
    "approver_id": "pilot-approver"
  }'
```

The response displays the tenant and approver credentials once. Store them in a password manager and enter them into the console's Tenant API key and Approver API key fields. Do not reuse a production credential. The console keeps entered credentials in the current browser tab only; clearing credentials removes them from the page.

### Purpose-bound permission check

1. Register two synthetic agents, for example `invoice-agent` and `review-agent`.
2. Grant `invoice-agent` an action permission with a purpose such as `invoice_reconciliation`.
3. Authorize the same agent/action/resource with exactly that purpose; expect the normal OPA decision path.
4. Change or omit the purpose; expect a deny for the purpose-scoped permission.
5. Keep purpose values sourced from trusted workflow context, never from free-form model output.

### Delegated-authority check

1. Copy the `permission_id` from the Permission registry.
2. Create a delegation from that source permission to the active `review-agent`.
3. Set an expiry within 24 hours. The gateway derives the action, resource, purpose, and high-risk setting from the source permission; the request cannot widen them.
4. Confirm the delegate can use only the inherited scope.
5. Revoke the delegation and confirm a subsequent authorization is denied.
6. Revoke the source permission and confirm any derived delegation is permanently revoked. Delegation is non-transitive.

The console's delegated-authority panel performs the create/list/revoke API calls. If an older browser tab is open, refresh the page to load the latest controls.


## Demo sequence

### 1. Connect the console

Open the static Trust Console at https://sovereign-trust-layer-1.onrender.com/?v=20270102-gold-spectrum. Confirm the Gateway API URL is `https://sovereign-staging-gateway-xv6n.onrender.com`, then enter the tenant API key and approver API key for the demo tenant. Credentials are held in the current browser tab only.

### 2. Register an agent

In Agent Identity, create an agent such as:

- Agent ID: `agent-demo`
- Display name: `Demo Procurement Agent`
- Description: `Synthetic demo identity`

The console places the returned `agt_` credential in the Agent credential field. This credential is shown only at registration/rotation; store it securely and do not share it.

### 3. Demonstrate the identity boundary

Call `POST /v1/authorize` with a valid tenant API key but without `X-Agent-Key`. Expected result: `401`.

Repeat with an invalid or revoked agent credential. Expected result: `401`.

Repeat with the active agent credential in `X-Agent-Key`. The request can now proceed to policy evaluation.

### 4. Demonstrate policy decisions

Use the configured demo permission:

- Agent: `agent-demo`
- Action: `send_email`
- Resource: `invoice-123`
- High-risk allowed: `false`

For a low-risk request, expect an allow decision. For a high-risk request, expect `require_approval` and an approval ID. A critical-risk request is denied by the sample OPA policy.

### 5. Demonstrate human approval

Inspect the approval using the tenant key. Approve or reject using the separate approver credential. The approval response confirms that recording approval does not itself execute the action.

Try to decide the same approval a second time. Expected result: `409`.

### 6. Demonstrate execution and replay behavior

Execute only an authorization that is allowed and, where required, approved. Include both:

- `X-API-Key`: tenant credential
- `X-Agent-Key`: the same active agent credential
- `Idempotency-Key`: a unique value for this action

The response should identify simulation mode and state that no side effect was performed. Repeat with the same idempotency key to demonstrate safe replay handling. Try a different key against the same authorization to demonstrate duplicate-execution rejection.

### 7. Demonstrate revocation

Rotate or revoke the agent credential, then try to use the previous credential for a new authorization or an existing authorization's execution. Expected result: `401`. This demonstrates that tenant authentication alone cannot substitute for active agent identity.

## Suggested customer narrative

"Your agent is not trusted because the model says it is safe. It has to present an active identity. The gateway then checks whether that identity may perform this exact action on this exact resource. Risky actions pause for an independent human decision. Even after approval, the action is not performed by the approval endpoint; a separate execution request must pass the gateway's checks. Today this demo simulates execution so we can validate the control path without touching real business systems."

## Pilot acceptance checklist

- [ ] Missing agent credential is rejected.
- [ ] Invalid agent credential is rejected.
- [ ] Revoked agent credential is rejected.
- [ ] Cross-tenant reads/actions are rejected.
- [ ] Unpermitted action is denied.
- [ ] High-risk action requires approval.
- [ ] Wrong-tenant approver cannot decide the approval.
- [ ] Duplicate approval decision is rejected.
- [ ] Pending/rejected action cannot execute.
- [ ] Execution requires tenant and agent credentials.
- [ ] Same idempotency key is replay-safe.
- [ ] Purpose mismatch and missing purpose are denied for purpose-scoped permissions.
- [ ] Delegation inherits exact source scope and cannot be chained.
- [ ] Expired, revoked, and source-revoked delegations are denied.
- [ ] Different idempotency key cannot execute the same authorization twice.
- [ ] Demo confirms no external side effect was performed.

## Before a real customer pilot

The current public deployment is not the production pilot environment. Before connecting customer systems or data, complete the PostgreSQL runtime cutover on a dedicated database, durable backups and restore rehearsal, TLS/network restrictions, secrets management, monitoring, real tool-adapter isolation, multi-process concurrency tests, independent security review and customer-specific legal/security review.


## MCP-connected synthetic email demonstration (MISSION 019)

The separate MCP adapter example is in
[examples/mcp-email-sandbox](../examples/mcp-email-sandbox/README.md). It
exposes `send_email`, `execute_approved_email`, and
`list_sandbox_inbox` to an MCP client.

Important distinctions:
- The tool adapter authenticates the registered agent and requests a gateway
  decision before its local synthetic mailbox is changed.
- Low-risk actions can be allowed; critical-risk actions are denied; high-risk
  actions are held for a human approver.
- The agent does not possess the approver credential.
- Execution rechecks the active agent identity and approval through the
  gateway's execution endpoint.
- The gateway executor remains simulation-only. The adapter writes to a local
  fake inbox only after the gateway records a successful simulation execution.
- No SMTP server, real email address, or external CRM is contacted.
- The MISSION 020 branch now binds the gateway authorization and approval to a
  canonical digest of the complete synthetic email arguments, and verifies
  the same arguments again at execution.
- To demonstrate tamper rejection: create a high-risk email, approve it, call
  `execute_approved_email` with a different `body_override` and observe HTTP
  403 / `not_executed`; then call it again without the override and observe
  exactly one delivery to the synthetic inbox.
- This does not yet bind a human principal/delegation chain or a destination
  receipt. It is still a simulation executor plus local fake inbox—not
  production external email delivery.

Run the complete setup from the example README. Do not deploy the adapter as a
public internet-facing service or use production credentials.
