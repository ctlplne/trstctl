-- How a rollout paces itself and what it came from. Nullable with no default:
-- a campaign opened before this has no batch limit of its own, no maintenance
-- windows, no earlier release recorded and no retry round.
ALTER TABLE agent_upgrade_campaigns
    ADD COLUMN IF NOT EXISTS batch_size integer;
ALTER TABLE agent_upgrade_campaigns
    ADD COLUMN IF NOT EXISTS windows jsonb;
ALTER TABLE agent_upgrade_campaigns
    ADD COLUMN IF NOT EXISTS generation integer;
ALTER TABLE agent_upgrade_campaigns
    ADD COLUMN IF NOT EXISTS previous_version text;

COMMENT ON COLUMN agent_upgrade_campaigns.batch_size IS
    'How many machines change at once. NULL reads as the default.';
COMMENT ON COLUMN agent_upgrade_campaigns.windows IS
    'Maintenance windows in UTC: orders leave and are fetched only inside them. NULL = always.';
COMMENT ON COLUMN agent_upgrade_campaigns.generation IS
    'First dispatch round that counts since a halted campaign was resumed. NULL reads as 1.';
COMMENT ON COLUMN agent_upgrade_campaigns.previous_version IS
    'The release most machines ran when the campaign opened, which go back returns to.';
