# Mission 012 — Stripe Billing and Usage Foundation

## Delivered

- Server-side Stripe Checkout Session creation in subscription mode.
- Server-side Stripe Billing Portal session creation.
- Plan price IDs are selected from server configuration; the browser cannot
  submit an arbitrary Stripe price ID.
- Stable per-organization checkout idempotency keys.
- Stripe-hosted redirect URL allow-list validation.
- Webhook signature verification over the raw request body using HMAC-SHA256,
  timestamp tolerance and constant-time comparison.
- Webhook event ID deduplication and transactional subscription updates.
- Handles checkout completion and asynchronous payment success/failure,
  subscription create/update/delete and invoice payment failure.
- Subscription entitlements and plan caps: Free, Starter, Growth and Enterprise.
- Agent registration cap enforced against active gateway agents.
- Usage ledger for agent actions, API requests and agent registrations.
- Internal usage ingestion and preflight quota reservation APIs protected by a
  dedicated `USAGE_INGESTION_KEY`.
- Quota reservations serialize by organization/metric, expire after five
  minutes, and must be consumed or released by a matching usage event.
- Console displays subscription state, plan and current calendar-month usage.

## Required Stripe setup

For SaaS mode configure:
- `STRIPE_SECRET_KEY` (test key first; use a restricted key with only required
  permissions where supported)
- `STRIPE_WEBHOOK_SECRET` (endpoint signing secret; not an API key)
- `STRIPE_PRICE_STARTER`, `STRIPE_PRICE_GROWTH`, `STRIPE_PRICE_ENTERPRISE`
- `STRIPE_SUCCESS_URL`, `STRIPE_CANCEL_URL`, `STRIPE_PORTAL_RETURN_URL`
  (all HTTPS)
- `USAGE_INGESTION_KEY` (separate service credential)

Set `DEPLOYMENT_MODE=saas` for SaaS; strict startup refuses incomplete Stripe
configuration. For self-hosted deployments use `DEPLOYMENT_MODE=self_hosted`;
Stripe billing is not required there.

Register `POST /webhooks/stripe` in Stripe and subscribe to:
`checkout.session.completed`,
`checkout.session.async_payment_succeeded`,
`checkout.session.async_payment_failed`,
`customer.subscription.created`,
`customer.subscription.updated`,
`customer.subscription.deleted`, and `invoice.payment_failed`.

## Usage integration boundary

The customer control plane exposes quota reservation, usage ingestion and
release endpoints. Agent registration is metered directly and its active-agent
cap is enforced here. The Trust Gateway's action-execution path is not yet
wired to call usage reservation/ingestion for every action or API request.
Until that integration is enabled, action/API usage dashboards and their quota
checks depend on an authenticated gateway-side producer. Do not claim complete
per-action billing enforcement yet.

## Validation and release gates

Tests cover webhook signature acceptance/rejection, timestamp replay window,
redirect URL allow-listing, control-plane contracts, SMTP and browser console
syntax. They do not prove a live Stripe account, actual card payment, webhook
delivery, tax treatment, refunds, chargebacks, accounting reconciliation,
regional tax compliance or production billing operations. Configure Stripe test
mode and complete end-to-end test transactions before considering launch.
