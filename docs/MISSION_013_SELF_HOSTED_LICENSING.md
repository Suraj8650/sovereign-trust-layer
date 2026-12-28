# Mission 013 — Self-Hosted Signed License Enforcement

## Delivered

- Offline license verification using Ed25519 signatures.
- The Trust Gateway contains only a public verification key. The signing private key stays in a separate license-issuance environment and is never packaged into the gateway image or repository.
- Signed claims bind a license to this product and can optionally bind it to a deployment ID.
- Claims include customer, license ID, validity window, feature entitlements, deployment-wide active-agent ceiling, and an explicit offline grace period.
- New agent registration checks the signed license and counts active agents under the same SQLite write transaction, preventing concurrent registrations from exceeding the licensed ceiling.
- An authenticated `GET /v1/license/status` endpoint reports the verified entitlement state. It requires `X-Master-Key`.
- A separate issuance utility signs claims using an externally supplied Ed25519 private key: `tools/issue_license.py`.
- CI verifies valid signatures, tampering, key type, deployment binding, not-before, expiry/grace behavior, malformed entitlement limits, Python compilation, and gateway image build.

## Safety behavior

Licensing is an entitlement check, not an authorization bypass or a kill switch for the trust system.

- `LICENSE_ENFORCEMENT` defaults to `false` for local development and CI demo compatibility. Set it to `true` for a licensed self-hosted deployment.
- If enforcement is enabled and the license or public key is missing, invalid, or unreadable, **new agent registration fails closed**.
- During the signed offline grace period, the license reports `grace` and registration remains available. Grace is capped at 30 days by verifier validation.
- After the grace period, new agent registration is blocked.
- A license without the `agent_identity` feature cannot register new agents.
- Reaching `max_agents` blocks further registrations across the whole gateway deployment, not per tenant.
- Existing agent authentication, policy checks, authorization, approval, execution, revocation, and audit verification are not disabled by license expiry. This intentionally avoids turning expiry into a sudden safety failure for already registered autonomous workloads.
- License expiry does not revoke existing agents or grant permissions.

## License claims

The signed payload is a JSON object with these required fields:

- `schema_version`: integer `1`
- `product`: `sovereign-trust-layer`
- `license_id`: unique license identifier
- `customer`: customer/legal entity display name
- `issued_at`, `not_before`, `expires_at`: Unix timestamps in seconds
- `features`: unique list of feature strings; agent registration requires `agent_identity`
- `max_agents`: deployment-wide active-agent maximum (1 to 1,000,000)
- `offline_grace_days`: integer from 0 to 30
- `deployment_id`: optional exact deployment binding

The license file is a JSON envelope containing base64url `payload` and `signature` values. The signature is Ed25519 over the exact decoded payload bytes. The issuer emits canonical JSON to ensure stable signing.

## Key and deployment setup

1. Generate an Ed25519 signing key pair in a hardened, access-controlled issuance environment. Keep the private key offline or in an HSM/KMS-backed signing service. Never commit it or copy it into a customer deployment.
2. Place only the PEM public key at `/etc/sovereign-trust/license-public-key.pem`.
3. Place the signed license envelope at `/etc/sovereign-trust/license.json`.
4. Mount both files read-only into the gateway container.
5. Configure:
   - `LICENSE_ENFORCEMENT=true`
   - `LICENSE_FILE=/etc/sovereign-trust/license.json`
   - `LICENSE_PUBLIC_KEY_FILE=/etc/sovereign-trust/license-public-key.pem`
   - `LICENSE_DEPLOYMENT_ID=<customer deployment identifier>` when the license contains a deployment binding
6. Configure the normal production secrets, TLS, database, backup and monitoring controls separately.

Example claims template (replace all values before signing):

```json
{
  "schema_version": 1,
  "product": "sovereign-trust-layer",
  "license_id": "license-customer-2027-001",
  "customer": "Example Customer Ltd",
  "issued_at": 1798761600,
  "not_before": 1798761600,
  "expires_at": 1830297600,
  "features": ["agent_identity", "audit"],
  "max_agents": 100,
  "offline_grace_days": 14,
  "deployment_id": "customer-prod-eu-01"
}
```

Issue the license in the protected issuer environment:

```bash
python tools/issue_license.py \
  --private-key /secure/issuer/ed25519-private.pem \
  --claims /secure/claims/customer.json \
  --output /secure/output/license.json
```

The gateway image does not contain the issuer utility or private signing key.

## Validation

CI tests cryptographic signature verification and basic entitlement boundaries. They do not constitute independent cryptographic review, key-custody audit, tamper-resistant host administration, hardware-backed signing, or production deployment verification. The current gateway still uses SQLite and requires production database, secret-management, TLS, backup/restore, monitoring, rate-limiting and independent security-review work before sensitive workloads.
