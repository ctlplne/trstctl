-- What each agent says about its own upgrades: whether it is ready for them and
-- what its upgrade guard last did. NULL is an agent too old to say.
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS upgrade_report jsonb;

COMMENT ON COLUMN agents.upgrade_report IS
    'The agent''s latest upgrade self-report, written only by its event. It can hold a rollout back, never push it on.';
