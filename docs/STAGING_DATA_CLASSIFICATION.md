# Staging database data classification and handling

**Status:** provisional engineering classification, 2 January 2027  
**Scope:** STL gateway PostgreSQL schema in `migrations/postgresql/001_gateway_schema.sql` and `004_audit_ots_proofs.sql`, plus the table inventory observed in the staging Neon preview.  
**Important:** this is not a legal determination or a production data inventory. Confirm actual deployed columns, row contents, retention, backups, exports, and any tables not present in the migrations before accepting customer data.

## Classification levels

| Level | Meaning | Required handling |
|---|---|---|
| Public | Approved product/documentation information intended for public release | Publish only after normal review |
| Internal | Operational metadata that is not customer content or a credential | Restrict to project operators; do not expose in public logs |
| Confidential | Tenant, agent, permission, authorization, approval, execution, or audit metadata that can reveal customer operations or identify people | Tenant-scoped access, TLS, encryption at rest, least privilege, minimized logging, documented retention and controlled export |
| Restricted secret | Authentication secrets or cryptographic private keys | Secret manager only; never store raw in application tables, logs, source control, tickets, or screenshots; rotate and audit access |

## Table-level inventory

| Table | Data represented by schema | Classification | Handling notes |
|---|---|---|---|
| `tenants` | Tenant ID, display name, status, creation time | Confidential | Treat display names and tenant IDs as customer identifiers; enforce tenant scope |
| `control_plane_org_links` | Organization-to-tenant mapping and creation time | Confidential | Identity/business relationship metadata; restrict to control-plane operators |
| `tenant_api_keys` | Key ID, tenant ID, credential hash, status and lifecycle timestamps | Restricted secret (hash material) / Confidential metadata | Raw API keys must never be persisted; protect hashes and pepper; rotation/revocation must be audited |
| `tenant_approver_keys` | Key ID, tenant, approver ID, credential hash, status and lifecycle timestamps | Restricted secret (hash material) / Confidential metadata | Same controls as tenant API keys; approver identity may be personal data |
| `agent_identities` | Tenant and agent IDs, display name, free-text description, credential hash, status and timestamps | Confidential; description may contain personal data | Do not permit secrets or customer payloads in descriptions; protect credential hashes |
| `agent_identity_events` | Tenant/agent IDs, event type and timestamp | Confidential | Security event metadata; retain only as long as required for investigations and audit |
| `action_permissions` | Tenant/agent IDs, action, resource, risk allowance, status and timestamps | Confidential | Resource names may expose business records or personal data; minimize and scope access |
| `action_authorizations` | Tenant/agent, action, resource and resource hash, jurisdiction, risk, decision, approval reference, policy version and expiry | Confidential; resource may be personal/sensitive | Prefer hashes or opaque references; never place full prompts or raw payloads in resource fields |
| `approvals` | Tenant/agent, action, resource hash, jurisdiction, risk, status, reason codes, policy version, approver and decision timestamps | Confidential; approver identifiers may be personal data | Human decision records; strict tenant scoping and immutable event history |
| `approval_events` | Approval/tenant IDs, event type, actor, decision and timestamp | Confidential | Security/audit evidence; restrict export and access |
| `action_executions` | Authorization/tenant IDs, idempotency key, status, result JSON and timestamps | Confidential; result JSON may contain customer content or personal data | Treat result JSON as untrusted customer data; redact/minimize, set retention and export rules before real adapters |
| `execution_events` | Execution/authorization/tenant IDs, event type, timestamp and details JSON | Confidential; details JSON may contain customer content | Do not store raw tool payloads or secrets; allow-list fields and redact before persistence |
| `audit_events` | Sequence, timestamp, event type, tenant/actor references, payload JSON, previous hash and event hash | Confidential; payload JSON may contain personal or customer data | Minimize payload; pseudonymize identifiers; append-only controls; backups and exports inherit this classification |
| `audit_chain_state` | Sequence and current chain-head hash | Confidential integrity metadata | Protect against unauthorized writes; include in backup/restore integrity checks |
| `audit_anchor_receipts` | Anchor ID, sequence, checkpoint hash, signed receipt JSON, timestamp and key ID | Confidential integrity metadata | Public-key receipt is not a private key; receipt continuity is security-critical |
| `audit_ots_proofs` | Checkpoint hash, sequence, canonical checkpoint JSON, binary proof, status, details and timestamps | Confidential integrity metadata | Proof contains commitments, not original audit payload; protect integrity and export proof separately |
| `playing_with_neon` | Present in the staging preview but not defined by the reviewed versioned gateway migrations | Unknown — quarantine pending owner confirmation | Do not assume it is synthetic or safe to delete; identify owner, columns, contents, dependencies and purpose |

## Cross-cutting data rules

1. **Default to Confidential.** Any new table or field is Confidential until explicitly classified. JSON/blob fields (`payload_json`, `result_json`, `details_json`, `reasons_json`, `receipt_json`, checkpoint JSON and proof bytes) require field-level review because their contents can vary.
2. **No raw credentials.** Store only appropriately keyed hashes for tenant, approver and agent credentials. Keep hash peppers, bearer tokens, signing private keys and database credentials in a secret manager. The external anchor private signing key must remain outside the gateway trust domain.
3. **No prompt or raw tool-payload logging.** Persist only the minimum authorization and outcome metadata required for security evidence. Explicitly redact provider responses, email bodies, document contents, access tokens and personal data.
4. **Tenant isolation.** Every tenant-owned read/write/export must be tenant-scoped in the data-access layer, not merely hidden in the UI. Test cross-tenant reads, writes, joins and exports.
5. **Retention is not yet approved.** Define per-category retention, deletion/erasure workflow, legal holds, backup expiry and audit retention with the design partner and legal reviewer. Do not invent a universal retention period.
6. **Backups and exports inherit classification.** Database snapshots, PITR branches, dumps, audit exports, support bundles and local restore copies must have access controls and retention no weaker than the source data.
7. **Residency and transfers.** Record provider region, backup region, subprocessors and any model/anchor provider data transfer. Jurisdiction labels in requests are not proof of data residency.
8. **Access and monitoring.** Restrict production database access to named operators and least-privilege roles; audit administrative access; alert on privilege changes, bulk exports and unusual reads.
9. **Test data.** Use synthetic data in staging. Do not copy production/customer records into staging. Keep test fixtures visibly labelled and separate from tenant data.

## Open verification actions

- [ ] Compare this inventory against the actual deployed PostgreSQL catalog and all 17 tables visible in the staging preview; explain any table not in the reviewed migrations.
- [ ] Inspect column types and constraints for every deployed table; confirm whether JSON fields contain free text, model output, personal data, or tool payloads.
- [ ] Confirm the purpose and owner of `playing_with_neon`; do not delete it until dependencies and ownership are established.
- [ ] Verify raw credentials are absent from all rows, audit records, logs, snapshots and exports; test with controlled synthetic canaries.
- [ ] Document actual Neon project/branch, region, backup/PITR retention and restore destinations without recording connection strings.
- [ ] Define retention/deletion schedules and support-access procedures with a qualified privacy/legal reviewer.
- [ ] Review the inventory whenever migrations add or alter a table/field; require classification in migration PR review.

## Release decision

This document establishes a provisional table-level classification baseline for the reviewed staging schema. **Data classification remains open** until the deployed schema, JSON/blob contents, unversioned tables, retention, backup copies and provider locations are verified. Do not use this document as evidence of DPDP/GDPR compliance or permission to process production/customer data.
