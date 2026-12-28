# Mission 004 — External Trust Anchoring

## Objective

Mission 003 created a local SHA-256 hash chain. Mission 004 adds a client
protocol for sending verified chain checkpoints to an independently operated
anchor service. The gateway does not hold the anchor service's private signing
key. It receives a signed receipt and verifies it with a separately provisioned
Ed25519 public key.

## Current implementation

- Build a checkpoint only after the local audit chain verifies successfully.
- Include a stable ledger ID, sequence number, chain head, creation time, and
  the previous anchor ID/checkpoint hash.
- Refuse to create another checkpoint when no new audit events exist since
  the previous locally recorded checkpoint.
- Send the checkpoint to a configured HTTPS anchor service using a bearer
  credential.
- Verify the Ed25519 signature on the returned receipt before saving it.
- Retrieve a previously anchored receipt from the remote service and verify
  its signature again.
- Store a local receipt index for continuity and operator convenience.
- Require master-key authentication for both gateway endpoints.

## Gateway endpoints

Create a checkpoint:

```http
POST /v1/audit/checkpoints/anchor
X-Master-Key: <control-plane-master-key>
```

Verify a remote checkpoint:

```http
GET /v1/audit/checkpoints/<anchor_id>/verify
X-Master-Key: <control-plane-master-key>
```

The create endpoint returns the remote anchor ID, sequence number, checkpoint
hash, anchoring time, and signing key ID. The verify endpoint retrieves the
receipt from the remote anchor service and validates its Ed25519 signature.

## External anchor service contract

This repository contains the gateway client and verification contract; it
does not deploy or operate a real external anchor provider.

The independently operated service must implement:

1. `POST /v1/checkpoints` accepting JSON `{"checkpoint": {...}}`.
2. Enforce the supplied `Idempotency-Key` so retries for the same checkpoint return the same receipt.
3. An immutable, uniquely addressable record for each accepted checkpoint.
4. A response with `checkpoint`, `anchor_id`, `anchored_at`, `key_id`,
   and base64-encoded `signature`.
5. An Ed25519 signature over UTF-8 canonical JSON (sorted keys, compact
   separators, non-ASCII preserved) of exactly these fields:
   `checkpoint`, `anchor_id`, `anchored_at`, and `key_id`.
6. `GET /v1/checkpoints/{anchor_id}` returning that same signed receipt.
7. Strong authentication, TLS, immutable retention, access logging, and
   independently administered backups.

The private signing key must remain inside the external anchor trust domain
(preferably a managed HSM/KMS or isolated signing service). The gateway receives
only the public key file and the bearer credential needed to call the service.
Never place the private signing key in this repository, container image, or
gateway environment.

## Configuration

Configure these values through the deployment's secret/configuration manager:

- `AUDIT_ANCHOR_URL`: HTTPS base URL of the external anchor API.
- `AUDIT_ANCHOR_TOKEN`: bearer token for the anchor API.
- `AUDIT_ANCHOR_PUBLIC_KEY_FILE`: mounted PEM-encoded Ed25519 public key.
- `AUDIT_LEDGER_ID`: stable unique ID for this ledger/deployment.

Do not enable anchoring against a provider until its API, signature behavior,
retention guarantees, key custody, and retrieval behavior have been independently
validated. Do not use demo credentials or a local mock as an external trust
anchor.

## Verification and limitations

The tests use a mock HTTP transport and generated test-only Ed25519 keys to
verify request formation, receipt signatures, altered-checkpoint rejection,
wrong-key rejection, remote retrieval, and corrupted local-chain rejection.
The Docker workflow checks authentication and fail-closed behavior when no
external service is configured.

A successful mock-based test proves the client protocol and cryptographic
verification logic only. It does not prove that an external provider is
available, immutable, independently administered, or configured in production.
A local database rollback may still erase the local receipt index; the remote
anchor's independently retained record is the recovery source. A production
recovery process must enumerate or otherwise securely retain remote anchor IDs,
retrieve signed receipts, and compare them with restored ledger state.
