-- Add purpose-bound permissions and bind the requested purpose to approvals/execution.
-- Existing rows receive an empty purpose, preserving legacy permission semantics.
ALTER TABLE action_permissions
    ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT '';

ALTER TABLE approvals
    ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT '';

ALTER TABLE action_authorizations
    ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT '';
