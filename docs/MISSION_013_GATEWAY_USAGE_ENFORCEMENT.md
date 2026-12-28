# Mission 013 — Gateway Usage Enforcement

## Delivered

- Gateway now detects customer-provisioned tenant mappings in its local SQLite
  control-plane link table.
- Before executing an authorized action for a linked customer tenant, the
  gateway requests a five-minute quota reservation from the customer control
  plane.
- It then consumes the reservation by recording an idempotent usage event
  before the executor is allowed to proceed.
- If the usage service is missing, unavailable, rejects the quota, or fails to
  record usage, the gateway marks the execution failed, records an audit event,
  and blocks the action.
- Deterministic reservation IDs prevent duplicate usage on execution retries.
- Legacy/demo tenants without a customer organization mapping remain
  unmetered; customer-provisioned tenants fail closed if metering is not
  configured.
- Shared private Docker network connects gateway and customer control plane.
- PostgreSQL is isolated on a separate internal-only network and is not
  reachable from gateway containers.
- Gateway and customer control plane share a dedicated usage service key.
- HTTP is disabled by default; explicit HTTP is limited to the local
  `customer-control-plane` Docker service name for development.

## Local deployment order

1. Start the root gateway stack first so it creates the
   `sovereign-trust-internal` Docker network.
2. Start the customer control-plane stack on that external network.
3. Configure `GATEWAY_URL=http://gateway:8000` and
   `GATEWAY_ALLOW_HTTP=true` only for local Docker development.
4. Configure gateway `USAGE_API_URL=http://customer-control-plane:8100`,
   `USAGE_INGESTION_KEY` and `USAGE_ALLOW_HTTP=true` only for local Docker
   development.
5. For production, use HTTPS for both service-to-service directions and set
   both HTTP allowances to false.

The usage ingestion key must be identical in the gateway and customer control
plane environment and must be generated/stored as a secret. Never commit it.

## Metering semantics and boundaries

The current billable metric is an action execution attempt that passed identity,
approval and current-policy checks and then reached the execution reservation
stage. Usage is consumed immediately before the executor runs. A failure after
that point may still count as an attempted action.

Agent registration caps are separately enforced by the customer control plane.
The gateway does not yet meter every chat request, policy evaluation, approval
read or arbitrary API request. The `api_requests` reservation API is available
for future integration but is not automatically applied to every route.

Legacy tenants without organization links are intentionally not billed. This
preserves existing local demos; a SaaS tenant must be created through the
customer provisioning flow to receive the mapping and fail-closed metering.

## Validation

Contract tests verify call ordering, fail-closed behavior and network
segmentation. The gateway identity suite still needs to pass after integration.
This does not replace live SaaS end-to-end tests with a running PostgreSQL
control plane, TLS, secret manager, Stripe test account and real provider setup.
