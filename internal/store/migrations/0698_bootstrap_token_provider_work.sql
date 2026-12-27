-- An enrollment token made in a provider's work session ends with that session at the latest.
ALTER TABLE agent_bootstrap_tokens ADD COLUMN IF NOT EXISTS provider_work_id text NOT NULL DEFAULT '';
