# Customer Onboarding and Tenant Provider Routing

## Current control-plane capabilities

The gateway already supports tenant provisioning, managed tenant and approver credentials, agent registration, permission creation, purpose-bound authorization, approval decisions, delegation, execution status, and audit verification.

The operations console now includes a tenant provider connection panel. It supports Groq and OpenAI BYOK credentials.

## Provider credential lifecycle

1. Tenant authenticates using its tenant API key.
2. Console submits provider choice, model choice, and API key over HTTPS.
3. Gateway accepts only the Groq or OpenAI fixed API origin; tenant-supplied base URLs are not supported.
4. Gateway validates the key against that provider's models endpoint.
5. Gateway encrypts the key using AES-256-GCM and a deployment-managed 32-byte KEK.
6. Only metadata is returned. The plaintext provider key is never returned or logged.
7. The provider/model preference is selected for that tenant.
8. Approved chat requests use the tenant's selected provider. If no tenant provider is configured, staging continues using the local mock AI service.

## Deployment prerequisite

Set STL_PROVIDER_CREDENTIAL_KEK to a base64-encoded, cryptographically random 32-byte key in the staging service's secret manager. Set STL_PROVIDER_CREDENTIAL_KEK_VERSION to a non-empty version identifier (default v1). Do not commit the key, paste it into GitHub issues, or place it in browser storage.

The key is not yet configured by this code change. Until the secret exists and a successful validation/encryption/decryption smoke test is recorded, tenant BYOK must be treated as implemented but not operationally enabled.

## Credential rotation and revocation

Submitting a replacement key for the same provider revokes the previous active credential and selects the new model. The DELETE credential endpoint revokes the specified tenant-owned credential. Revoking the selected provider removes that tenant's provider preference; the gateway then falls back to the staging mock rather than silently selecting another provider.

KEK rotation requires a planned re-encryption process and verified backup. Do not simply replace the KEK: existing ciphertext would become undecryptable. A dual-key migration and recovery procedure is a remaining engineering task.

## Boundaries

- This is tenant BYOK for model inference, not a general-purpose secrets manager.
- Provider credentials are not action-tool credentials.
- Model-provider selection does not grant action permissions or bypass OPA, approval, identity, or execution checks.
- The current chat endpoint is not equivalent to universal agent/tool interception.
- Real-world action adapters remain disabled.
