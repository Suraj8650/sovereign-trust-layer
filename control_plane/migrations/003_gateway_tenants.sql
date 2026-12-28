CREATE TABLE IF NOT EXISTS cp_gateway_tenants (
    organization_id UUID PRIMARY KEY REFERENCES cp_organizations(organization_id),
    tenant_id TEXT NOT NULL UNIQUE,
    encrypted_tenant_key TEXT NOT NULL,
    encrypted_approver_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
      CHECK (status IN ('active', 'suspended', 'provisioning', 'failed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
