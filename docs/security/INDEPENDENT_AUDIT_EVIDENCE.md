# Independent Audit Evidence Verification

**Status:** Verification tooling and procedure; not a certification or independent audit opinion.

## Evidence layers

1. Local ledger integrity: PostgreSQL audit chain sequence, previous-hash links, event hashes, and stored head.
2. External signed anchor: independently operated HTTPS service returns an Ed25519-signed receipt. The gateway verifies the signature against a separately provisioned public key.
3. Public timestamp: OpenTimestamps proof is considered Bitcoin-verified only when the OTS verifier explicitly reports Bitcoin block success.
4. Privacy boundary: checkpoints contain sequence number and ledger head hash, not raw audit events, prompts, action arguments, or credentials.

## Verification

Run from a controlled environment with read-only database access and the independent anchor public key mounted:

    python scripts/audit_evidence_report.py --output audit-evidence-report.json

Use --skip-remote only for an offline signature/proof check; it does not establish that the remote anchor still serves the receipt.

The report includes local ledger validity, event count and head hash; stored anchor IDs, sequence numbers, checkpoint hashes and signature verification; remote verification result when enabled; stored OTS status and fresh verifier result; and explicit privacy flags.

A valid local chain does not prove that an attacker could not rewrite both the ledger and its local chain head. External signatures and independently controlled immutable storage are required to reduce that risk.

## Independent custody requirements

- Anchor signing private key remains outside the gateway and is controlled by the anchor operator.
- Gateway stores only the anchor public key and access token; private signing material must never be deployed to the gateway.
- Anchor receipt retention and deletion protection are configured by the independent anchor operator.
- Public OTS calendars receive only the checkpoint commitment.
- Record anchor operator, key ID, public-key fingerprint, retention policy, and independent verification date in the evidence register.

## Current limitations

The verifier is implemented, but a successful live remote verification run and independent custody review must be recorded before this control is marked operationally verified. Rekor publication is an additional public transparency signal, not a replacement for the independent Ed25519 anchor.
