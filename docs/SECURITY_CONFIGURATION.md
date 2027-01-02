# Security Configuration

The gateway requires two independent, high-entropy secrets for cryptographic operations.

| Variable | Purpose | Requirements |
| --- | --- | --- |
| `CREDENTIAL_HASH_PEPPER` | HMAC-SHA256 hashing of tenant and approver API credentials | Dedicated secret; stable across all gateway instances and deployments |
| `AUDIT_PSEUDONYM_KEY` | HMAC-SHA256 pseudonymization of tenant, agent and action references in audit exports | Separate dedicated secret; stable across all gateway instances and deployments |

## Deployment requirements

- Configure both variables in every gateway environment before accepting traffic.
- Generate independent random values with a cryptographically secure secret manager.
- Never reuse `MASTER_ADMIN_KEY`, `GATEWAY_PROVISIONING_KEY`, or either cryptographic key for another purpose.
- Do not commit values to source control, Dockerfiles, workflow files, logs, tickets, or chat.
- Keep each value stable across replicas and deployments. Rotating either value requires a planned migration/rotation procedure.
- Back up both values securely. Losing them can prevent credential verification or consistent audit pseudonymization.
- CI uses disposable test-only values. Those values must never be copied into staging or production.

The Render Blueprint declares both values as manually supplied secrets (`sync: false`). The production Compose file uses required-variable substitutions so startup fails rather than silently running without the keys.

## Legacy credential migration

Existing tenant and approver credential hashes created with legacy SHA-256 are verified through a compatibility path and upgraded to keyed HMAC-SHA256 after successful authentication. Keep the pepper stable during and after migration. Do not remove the compatibility path until the deployment's migration status has been audited and an explicit retirement release is prepared.
