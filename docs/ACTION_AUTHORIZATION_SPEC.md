
# Sovereign Trust Layer — Action Authorization MVP

## Goal
Add a separate authorization endpoint for AI-agent actions without changing the existing `/v1/chat` behavior.

## Endpoint
POST /v1/authorize

The caller must provide the existing X-API-Key header.
The API key identifies the tenant. Caller cannot choose or spoof tenant identity.

## Request
{
  "agent_id": "agent-demo",
  "action": "send_email",
  "resource": "customer@example.com",
  "jurisdiction": "IN-DPDP",
  "risk_level": "high",
  "context": "Send the user-approved invoice email"
}

Required: agent_id, action, resource, jurisdiction, risk_level.
Optional: context.

Reject unknown fields and invalid values.
risk_level must be low, medium, high, or critical.
Avoid secrets and unnecessary personal data in context.

## Decisions
allow
require_approval
deny

## Initial Policy
- Default deny if permission is missing.
- Critical risk actions are denied in MVP.
- High risk actions require approval unless explicitly permitted.
- Low and medium risk actions require an explicit policy grant.
- Tenant identity comes only from authenticated API key.
- Policy failure or invalid response must fail closed.

## Audit
Record timestamp, tenant, agent, action, resource, risk, decision, reason, and policy version.
Never record API keys or secrets.
Do not change existing chat audit behavior.

## Acceptance Tests
1. Missing API key returns 401.
2. Invalid API key returns 401.
3. Invalid request returns 422.
4. Tenant spoofing is rejected.
5. Unknown permission defaults to deny.
6. Critical risk action is denied.
7. High risk action requires approval.
8. Allowed action requires explicit permission.
9. Policy outage fails closed.
10. Decisions create audit records.
11. Existing /v1/chat tests continue passing.

## Limitations
This is a prototype, not a security certification or legal compliance guarantee.
The MVP does not execute actions or deliver a human approval workflow.
Production use requires independent security review and deployment hardening.
