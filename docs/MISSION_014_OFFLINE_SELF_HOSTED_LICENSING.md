# Mission 014 — Offline Self-Hosted Licensing

## Delivered

- Offline Ed25519 signed license token verification shared by gateway and
  customer control plane.
- Strict algorithm/type/key-ID validation; public verification key only.
- Required issuer, product, edition, customer, deployment, issue/not-before,
  expiry, grace, feature and capacity claims.
- License is cryptographically bound to a configured deployment identifier.
- Offline grace is capped at 30 days.
- Strict self-hosted startup refuses missing, invalid, wrongly bound or fully
  expired licenses.
- SaaS deployments do not require a self-hosted license.
- Feature gating covers gateway chat, agent execution, agent management,
  tenant management, policy management, team invitations, customer control
  plane and external audit anchoring.
- Capacity limits cover active agents, tenants and organizations.
- During offline grace, existing agent execution and audit anchoring continue;
  new provisioning, agents, policy changes and invitations are blocked.
- Console shows the current license status.
- Vendor-side keypair generation and license issuance scripts are included;
  no private key is included in the repository.

## Vendor key operations

Run these tools offline in a controlled vendor environment:

```bash
python operator_tools/generate_license_keypair.py \
  --private-output /secure/offline/stl-license-private.pem \
  --public-output /secure/distribution/stl-license-public.pem
```

Keep the private key offline, encrypted at rest by the operator's secure
storage, backed up and access-controlled. Never commit or distribute it.
Distribute only the public key.

Create a JSON claims file containing:
- `iss`: `Sovereign Trust Licensing`
- `license_id`, `customer_id`, `deployment_id`
- `product`: `sovereign-trust-layer`
- `edition`: `self_hosted`
- `iat`, `nbf`, `exp`, `grace_until` as Unix seconds
- `features`: explicit feature allow-list
- `limits`: integer limits including `max_agents`, `max_tenants`,
  `max_organizations`

Issue and self-verify the token:

```bash
python operator_tools/issue_license.py \
  --private-key /secure/offline/stl-license-private.pem \
  --payload /secure/offline/customer-license.json \
  --key-id stl-license-2026-01 \
  --output /secure/offline/customer-license.token
```

The issuer script validates the token against the derived public key before
writing it. The private signing key never enters the application image.

## Customer deployment configuration

Set the same values in both gateway and customer control plane:
- `DEPLOYMENT_MODE=self_hosted`
- `LICENSE_REQUIRED=true`
- `LICENSE_TOKEN`
- `LICENSE_PUBLIC_KEY_PEM`
- `LICENSE_PUBLIC_KEY_ID`
- `LICENSE_DEPLOYMENT_ID` (must exactly match the signed claim)

The public key ID and deployment ID are mandatory. Restart both services after
license renewal. The console and master-authenticated gateway endpoint expose
license status, never the token.

## License behavior

- Active: licensed features and capacity limits apply.
- Grace: existing execution and audit anchoring remain available; new
  provisioning and management operations are blocked.
- Expired beyond grace: strict startup fails closed.
- Missing or invalid signature, untrusted key ID, wrong issuer/product/edition
  or wrong deployment binding: startup/request denied.

This is offline licensing. There is no online revocation or automatic renewal
service in this mission; a replacement signed token and controlled restart are
required. Key rotation currently uses a configured key ID/public key pair and
requires coordinated deployment configuration. Independent legal review,
license terms, customer support, issuance workflow, key custody and recovery
remain operator responsibilities.
