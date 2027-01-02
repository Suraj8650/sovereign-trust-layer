-- Bounded, non-transitive agent-to-agent delegation.
-- Grants reference direct action_permissions only; they cannot form delegation chains.
CREATE TABLE IF NOT EXISTS agent_delegations (
    delegation_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source_permission_id TEXT NOT NULL,
    delegator_agent_id TEXT NOT NULL,
    delegate_agent_id TEXT NOT NULL,
    created_by TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'expired')),
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_agent_delegations_delegate
    ON agent_delegations(tenant_id, delegate_agent_id, status, expires_at);

CREATE INDEX IF NOT EXISTS idx_agent_delegations_source
    ON agent_delegations(tenant_id, source_permission_id, status);
