CREATE TABLE IF NOT EXISTS cp_users (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    email TEXT,
    display_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (issuer, subject)
);

CREATE TABLE IF NOT EXISTS cp_organizations (
    organization_id UUID PRIMARY KEY,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 2 AND 160),
    slug TEXT NOT NULL UNIQUE CHECK (length(slug) BETWEEN 3 AND 80),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    created_by_issuer TEXT NOT NULL,
    created_by_subject TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (created_by_issuer, created_by_subject)
      REFERENCES cp_users(issuer, subject)
);

CREATE TABLE IF NOT EXISTS cp_memberships (
    organization_id UUID NOT NULL REFERENCES cp_organizations(organization_id),
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'removed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, issuer, subject),
    FOREIGN KEY (issuer, subject) REFERENCES cp_users(issuer, subject)
);

CREATE INDEX IF NOT EXISTS cp_memberships_user_idx
  ON cp_memberships(issuer, subject, status);

CREATE TABLE IF NOT EXISTS cp_security_events (
    event_id UUID PRIMARY KEY,
    organization_id UUID REFERENCES cp_organizations(organization_id),
    actor_issuer TEXT NOT NULL,
    actor_subject TEXT NOT NULL,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS cp_security_events_org_time_idx
  ON cp_security_events(organization_id, created_at DESC);
