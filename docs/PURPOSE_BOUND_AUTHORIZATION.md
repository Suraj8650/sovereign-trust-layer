# Purpose-bound action authorization

STL action permissions can be scoped to an explicit business purpose in addition to tenant, agent, action and resource.

## Configure a purpose-scoped permission

Create a permission using the tenant control-plane API:

```http
POST /v1/control/permissions
X-API-Key: <tenant-api-key>
Content-Type: application/json
```

```json
{
  "agent_id": "invoice-agent",
  "action": "read_record",
  "resource": "record:invoice-001",
  "purpose": "invoice_reconciliation",
  "allow_high_risk": false
}
```

An authorization request must declare the same purpose:

```json
{
  "agent_id": "invoice-agent",
  "action": "read_record",
  "resource": "record:invoice-001",
  "jurisdiction": "IN-DPDP",
  "risk_level": "low",
  "purpose": "invoice_reconciliation",
  "action_arguments": { "record_id": "invoice-001" }
}
```

A different or missing purpose does not match that purpose-scoped permission and is denied by OPA. Existing permissions with an empty purpose retain their previous behavior for backward compatibility; customers should migrate sensitive permissions to explicit purposes.

## Integrity binding

The purpose is included in the canonical action envelope (sovereign-action-envelope-v2) and therefore in the SHA-256 request digest. The authorization record, pending approval and execution path use the same purpose value. Approval remains bound to the exact action payload and purpose; changing either causes execution to fail closed.

The audit ledger records the request digest and policy decision rather than storing free-form purpose text in its event payload. Permission grant/revocation audit events store a keyed purpose reference.

## Migration

PostgreSQL deployments must apply:

```sh
psql "$GATEWAY_DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/postgresql/005_purpose_bound_authorization.sql
```

SQLite deployments receive additive columns during gateway initialization. Existing records receive an empty purpose. Existing authorization records created with the prior digest envelope fail closed at execution and must be re-authorized.

## Security boundary

Purpose is a policy attribute, not proof that the declared purpose is truthful. A trusted caller must supply the purpose from its own authenticated workflow context; do not accept a model-generated purpose as authoritative. STL does not independently establish legal basis or certify DPDP/GDPR compliance.