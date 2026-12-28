CREATE TABLE IF NOT EXISTS cp_support_grants (
    grant_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES cp_organizations(organization_id),
    email TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes JSONB NOT NULL,
    invited_by_issuer TEXT NOT NULL,
    invited_by_subject TEXT NOT NULL,
    support_issuer TEXT,
    support_subject TEXT,
    status TEXT NOT NULL DEFAULT 'pending'
      CHECK (status IN ('pending', 'active', 'revoked', 'expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS cp_support_grants_org_status_idx
  ON cp_support_grants(organization_id, status, expires_at);

CREATE INDEX IF NOT EXISTS cp_support_grants_identity_idx
  ON cp_support_grants(support_issuer, support_subject, status, expires_at);

CREATE UNIQUE INDEX IF NOT EXISTS cp_support_grants_pending_email_unique
  ON cp_support_grants(organization_id, email) WHERE status = 'pending';
