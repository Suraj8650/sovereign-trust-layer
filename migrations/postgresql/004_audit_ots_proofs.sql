-- Additive OpenTimestamps proof storage. Existing audit records are untouched.
CREATE TABLE IF NOT EXISTS audit_ots_proofs (
    checkpoint_hash TEXT PRIMARY KEY,
    sequence_number BIGINT NOT NULL UNIQUE,
    checkpoint_json TEXT NOT NULL,
    proof BYTEA NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_confirmation', 'bitcoin_verified')),
    details TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ots_status
    ON audit_ots_proofs(status, sequence_number);
