# Staging checkpoint transparency with Sigstore Rekor

## Scope

The staging model-agent smoke can publish a narrowly scoped checkpoint statement to
the public Sigstore Rekor transparency log. This is an independent public
transparency record, not a replacement for the separately administered HTTPS
audit-anchor service described in `EXTERNAL_TRUST_ANCHORING.md`.

The workflow publishes only a synthetic staging checkpoint statement containing:

- format identifier `sovereign-trust-staging-checkpoint-v1`;
- environment label `staging`;
- SHA-256 checkpoint hash;
- positive audit sequence number;
- OpenTimestamps status.

It does not publish prompts, model responses, customer identifiers, tenant data,
database rows, credentials, or the checkpoint's underlying audit events. Rekor
will retain the artifact digest, signature, and short-lived signing certificate
as public transparency metadata.

## Signing and verification

The GitHub Actions workflow uses GitHub OIDC with Sigstore keyless signing.
No long-lived signing private key is stored in GitHub secrets or in the gateway.
Cosign submits the signature metadata to Rekor and produces a Sigstore bundle.

The same job immediately runs `cosign verify-blob` with the exact expected
GitHub Actions workflow identity and GitHub's OIDC issuer. This verifies the
artifact signature, certificate identity, and transparency-log inclusion
proof. The artifact and bundle are retained as a 90-day Actions artifact so
an independent verifier can repeat the check.

Expected signing identity:

```text
https://github.com/Suraj8650/sovereign-trust-layer/.github/workflows/phone-pilot-model-agent.yml@refs/heads/mission-021-render-staging-infrastructure
```

OIDC issuer:

```text
https://token.actions.githubusercontent.com
```

## Operational guardrails

- The workflow is manually dispatched and runs against the dedicated staging
  gateway and staging Git branch only.
- Rekor publication is conditional on a successful model-agent smoke and a
  newly submitted non-empty OpenTimestamps checkpoint.
- The checkpoint sequence must be greater than zero.
- If the staging master-admin secret is absent, the OTS step skips and no Rekor
  publication occurs.
- The public Rekor submission is append-only and cannot be withdrawn. Only
  synthetic staging hashes and metadata are eligible for submission.
- A successful Rekor inclusion proves that the signed checkpoint statement
  was recorded in the transparency log. It does not prove the AI action was
  correct, lawful, authorized, or safe, and it does not independently verify
  Bitcoin confirmation of the OpenTimestamps proof.
- This integration does not satisfy the external HTTPS anchor provider
  contract. That provider still requires an independently operated API,
  Ed25519 receipt signing, immutable retention, and retrieval verification.

## Evidence required before describing it as operational

A completed workflow run must show:

1. hosted model-agent staging smoke passed;
2. a positive-sequence OTS checkpoint was submitted;
3. Cosign keyless signing completed;
4. `cosign verify-blob` passed with the exact workflow identity;
5. the Sigstore bundle and hash-only artifact were retained.

Until all five are observed in a real run, this document describes the
implemented workflow path, not a verified external anchor deployment.
