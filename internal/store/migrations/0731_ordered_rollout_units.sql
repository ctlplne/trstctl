-- SPDX-License-Identifier: BUSL-1.1
-- What each unit of a run holds or serves, for lists, the inventory and the CBOM.

CREATE TABLE IF NOT EXISTS ordered_rollout_units (
    tenant_id      uuid        NOT NULL,
    run_id         text        NOT NULL,
    destination_id text        NOT NULL,
    unit_id        text        NOT NULL CHECK (length(unit_id) BETWEEN 1 AND 256),
    name           text        NOT NULL DEFAULT '',
    kind           text        NOT NULL DEFAULT '',
    version        text        NOT NULL DEFAULT '',
    phase          text        NOT NULL,
    state          text        NOT NULL,
    active         jsonb       NOT NULL DEFAULT '[]'::jsonb,
    why            text        NOT NULL DEFAULT '',
    next           text        NOT NULL DEFAULT '',
    seen_at        timestamptz NOT NULL,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, run_id, destination_id, unit_id)
);

ALTER TABLE ordered_rollout_units ENABLE ROW LEVEL SECURITY;
ALTER TABLE ordered_rollout_units FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ordered_rollout_units_isolation ON ordered_rollout_units;
CREATE POLICY ordered_rollout_units_isolation ON ordered_rollout_units
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON ordered_rollout_units TO trstctl_app;
