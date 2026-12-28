ALTER TABLE cp_users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS cp_oauth_states (
    state_hash TEXT PRIMARY KEY,
    nonce TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS cp_oauth_states_expiry_idx
  ON cp_oauth_states(expires_at);

CREATE TABLE IF NOT EXISTS cp_sessions (
    session_hash TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    csrf_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (issuer, subject) REFERENCES cp_users(issuer, subject)
);

CREATE INDEX IF NOT EXISTS cp_sessions_user_idx
  ON cp_sessions(issuer, subject, expires_at);

CREATE INDEX IF NOT EXISTS cp_sessions_expiry_idx
  ON cp_sessions(expires_at) WHERE revoked_at IS NULL;
