-- SPDX-License-Identifier: BUSL-1.1
-- The saved order in which a renewed certificate reaches several destinations, as a
-- person approved it. Written only by projecting events.

CREATE TABLE IF NOT EXISTS ordered_rollouts (
    tenant_id      uuid        NOT NULL,
    id             text        NOT NULL CHECK (length(id) BETWEEN 1 AND 64),
    identity_id    uuid        NOT NULL,
    name           text        NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    revision       integer     NOT NULL CHECK (revision > 0),
    status         text        NOT NULL CHECK (status IN ('active', 'ended')),
    plan           jsonb       NOT NULL,
    created_by     text        NOT NULL DEFAULT '',
    held_why       text        NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE ordered_rollouts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ordered_rollouts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ordered_rollouts_isolation ON ordered_rollouts;
CREATE POLICY ordered_rollouts_isolation ON ordered_rollouts
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON ordered_rollouts TO trstctl_app;
-- One certificate has one order.
CREATE UNIQUE INDEX IF NOT EXISTS ordered_rollouts_one_per_identity_idx
    ON ordered_rollouts (tenant_id, identity_id) WHERE status <> 'ended';
