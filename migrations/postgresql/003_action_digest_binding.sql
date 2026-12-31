-- Bind approvals and execution authorization to the exact canonical action arguments.
-- Existing rows receive an empty digest and must fail closed at execution until re-authorized.
ALTER TABLE approvals
    ADD COLUMN IF NOT EXISTS request_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals
    ADD COLUMN IF NOT EXISTS action_arguments_json TEXT NOT NULL DEFAULT '{}';

ALTER TABLE action_authorizations
    ADD COLUMN IF NOT EXISTS request_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE action_authorizations
    ADD COLUMN IF NOT EXISTS action_arguments_json TEXT NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_action_authorizations_request_digest
    ON action_authorizations (tenant_id, request_digest);
