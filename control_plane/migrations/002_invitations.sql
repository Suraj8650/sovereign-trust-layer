CREATE TABLE IF NOT EXISTS cp_invitations (
    invitation_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES cp_organizations(organization_id),
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
    token_hash TEXT NOT NULL UNIQUE,
    invited_by_issuer TEXT NOT NULL,
    invited_by_subject TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
      CHECK (status IN ('pending', 'accepted', 'revoked', 'expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    accepted_by_issuer TEXT,
    accepted_by_subject TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS cp_invitations_org_status_idx
  ON cp_invitations(organization_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS cp_invitations_expiry_idx
  ON cp_invitations(expires_at) WHERE status = 'pending';

CREATE UNIQUE INDEX IF NOT EXISTS cp_invitations_pending_email_unique
  ON cp_invitations(organization_id, email) WHERE status = 'pending';
