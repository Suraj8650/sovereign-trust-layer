# Action adapter boundary

The gateway now uses an explicit action-to-adapter registry after authorization,
approval, current-policy revalidation, and idempotency reservation.

## Current capability

- `send_email` is registered to `SimulationEmailAdapter` only.
- The simulation adapter never sends email and always reports
  `side_effect_performed: false`.
- Unknown actions fail closed with HTTP 422 before an execution is reserved.
- Adapter exceptions are converted to a bounded error code in execution events
  and audit metadata. Raw provider exception text is never returned to clients.
- A failed adapter execution is marked failed and cannot be silently replayed
  as a successful operation.

## Requirements before registering a real connector

A real adapter is not enabled by this change. It must have all of the following:

1. Tenant-scoped credentials retrieved from an encrypted credential provider.
2. Credential rotation and revocation that are enforced at execution time.
3. Provider-specific idempotency or a reconciliation strategy for ambiguous
   timeouts; the gateway must not blindly retry side effects.
4. Strict destination/resource allowlists and action-argument validation.
5. Bounded network timeouts, TLS verification, safe redirect handling, and
   sanitized errors.
6. Integration tests against a local synthetic provider and hosted tests using
   an explicitly provisioned non-production account.

Do not register an adapter that accepts arbitrary URLs, arbitrary shell
commands, or shared cross-tenant credentials. Do not use the simulation
adapter as evidence that external execution is available.

## Release status

The adapter contract and simulation path are implemented. External side-effect
adapters and the tenant-scoped encrypted connector credential vault remain
unimplemented; therefore STL is not yet ready for consequential customer
actions or a production pilot.
