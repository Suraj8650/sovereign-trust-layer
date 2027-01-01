# STL security configuration

## Required secret values

Configure these values as encrypted environment variables on every gateway deployment:

- `CREDENTIAL_HASH_PEPPER`: a dedicated, high-entropy secret used to HMAC tenant and approver credentials. Keep it stable across deploys and instances. Back it up securely; changing it without a coordinated credential rehash/rotation will invalidate existing keyed credential hashes.
- `AUDIT_PSEUDONYM_KEY`: a separate high-entropy secret used to create stable, non-reversible audit references for tenant, agent, and action identifiers. Keep it stable across deploys and instances so audit correlation remains consistent.

Generate each value independently using a cryptographically secure random generator. Do not reuse the master administrator key, provisioning key, or each other. Never commit real values to the repository or paste them into issues, logs, or chat.

## Existing credential migration

The gateway accepts legacy SHA-256 credential hashes only for verification. On the first successful authentication, it upgrades the stored hash to keyed HMAC-SHA-256. No new credentials are stored using the legacy format. Keep the pepper unchanged during and after this migration.

## Local tests

The Docker Compose file contains clearly labelled local-only test values. They are not suitable for staging or production. Replace them with independently generated secrets in any non-local deployment.

## Audit data

Audit files store keyed pseudonymous references rather than raw tenant, agent, and action identifiers. Free-form policy reason text is not persisted; only bounded machine-readable reason codes or a redaction marker are recorded.
