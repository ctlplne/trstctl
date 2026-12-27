-- Whether an agent certificate has authenticated on the agent channel. One that
-- was renewed and never used may be replaced by a second renewal; one that was
-- used may not. Certificates recorded before this column count as used.
-- Projected from agent.heartbeat.
ALTER TABLE agent_certificate_bindings ADD COLUMN IF NOT EXISTS used boolean NOT NULL DEFAULT true;
ALTER TABLE agent_certificate_bindings ALTER COLUMN used SET DEFAULT false;
