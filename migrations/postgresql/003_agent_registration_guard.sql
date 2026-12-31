-- Targeted lock row for the deployment-wide licensed agent cap.
-- Serializes only agent registrations competing for the global license limit.
CREATE TABLE IF NOT EXISTS agent_registration_guard (
    guard_id SMALLINT PRIMARY KEY CHECK (guard_id = 1)
);
INSERT INTO agent_registration_guard (guard_id)
VALUES (1)
ON CONFLICT (guard_id) DO NOTHING;
