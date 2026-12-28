CREATE TABLE IF NOT EXISTS cp_subscriptions (
    organization_id UUID PRIMARY KEY REFERENCES cp_organizations(organization_id),
    stripe_customer_id TEXT,
    stripe_subscription_id TEXT UNIQUE,
    plan TEXT NOT NULL DEFAULT 'free'
      CHECK (plan IN ('free', 'starter', 'growth', 'enterprise')),
    status TEXT NOT NULL DEFAULT 'active'
      CHECK (status IN ('active', 'trialing', 'past_due', 'unpaid', 'incomplete', 'canceled', 'paused')),
    current_period_end TIMESTAMPTZ,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
    last_event_created BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS cp_subscriptions_customer_idx
  ON cp_subscriptions(stripe_customer_id);

CREATE TABLE IF NOT EXISTS cp_checkout_requests (
    idempotency_key TEXT PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES cp_organizations(organization_id),
    plan TEXT NOT NULL CHECK (plan IN ('starter', 'growth', 'enterprise')),
    stripe_session_id TEXT NOT NULL,
    checkout_url TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cp_billing_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cp_usage_events (
    event_id UUID PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    organization_id UUID NOT NULL REFERENCES cp_organizations(organization_id),
    metric TEXT NOT NULL CHECK (metric IN ('agent_actions', 'api_requests', 'agents_registered')),
    quantity BIGINT NOT NULL CHECK (quantity > 0),
    source TEXT NOT NULL DEFAULT 'gateway',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS cp_usage_org_metric_time_idx
  ON cp_usage_events(organization_id, metric, occurred_at DESC);

CREATE TABLE IF NOT EXISTS cp_usage_reservations (
    reservation_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES cp_organizations(organization_id),
    metric TEXT NOT NULL CHECK (metric IN ('agent_actions', 'api_requests', 'agents_registered')),
    quantity BIGINT NOT NULL CHECK (quantity > 0),
    status TEXT NOT NULL DEFAULT 'reserved'
      CHECK (status IN ('reserved', 'consumed', 'released', 'expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS cp_usage_reservations_org_metric_idx
  ON cp_usage_reservations(organization_id, metric, expires_at)
  WHERE status = 'reserved';
