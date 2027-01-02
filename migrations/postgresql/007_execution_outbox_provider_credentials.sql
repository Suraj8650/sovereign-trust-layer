-- Durable execution dispatch ledger and tenant-scoped encrypted model credentials.
-- Additive and idempotent. Existing executions and tenant credentials are unchanged.

CREATE TABLE IF NOT EXISTS execution_outbox (
    outbox_id TEXT PRIMARY KEY,
    execution_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('pending', 'leased', 'dispatching', 'succeeded', 'failed', 'uncertain')
    ),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    available_at TEXT NOT NULL,
    lease_owner TEXT,
    lease_token TEXT,
    lease_expires_at TEXT,
    provider_reference TEXT,
    outcome_evidence_id TEXT,
    last_error_code TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_execution_outbox_pending
    ON execution_outbox(status, available_at, created_at);
CREATE INDEX IF NOT EXISTS idx_execution_outbox_tenant
    ON execution_outbox(tenant_id, created_at);

CREATE TABLE IF NOT EXISTS tenant_provider_credentials (
    credential_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('groq', 'openai')),
    model TEXT NOT NULL,
    key_version TEXT NOT NULL,
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_provider_credentials_tenant
    ON tenant_provider_credentials(tenant_id, provider, status, created_at);

CREATE TABLE IF NOT EXISTS tenant_provider_preferences (
    tenant_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL CHECK (provider IN ('groq', 'openai')),
    model TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
