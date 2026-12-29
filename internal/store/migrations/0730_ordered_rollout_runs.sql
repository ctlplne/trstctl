-- SPDX-License-Identifier: BUSL-1.1
-- One renewal that goes through an order. state is the whole run after its last change;
-- plan is the order that the run started with, so that a later change alters no open run.

CREATE TABLE IF NOT EXISTS ordered_rollout_runs (
    tenant_id      uuid        NOT NULL,
    id             text        NOT NULL CHECK (length(id) BETWEEN 1 AND 64),
    rollout_id     text        NOT NULL,
    identity_id    uuid        NOT NULL,
    step           text        NOT NULL CHECK (length(step) BETWEEN 1 AND 16),
    status         text        NOT NULL CHECK (status IN ('running', 'paused', 'stopped')),
    sequence       integer     NOT NULL CHECK (sequence >= 0),
    plan           jsonb       NOT NULL,
    state          jsonb       NOT NULL,
    started_at     timestamptz NOT NULL,
    changed_at     timestamptz NOT NULL,
    ended_at       timestamptz,
    -- Whether the agents were told to forget what the run left with them.
    cleaned        boolean     NOT NULL DEFAULT false,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE ordered_rollout_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ordered_rollout_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ordered_rollout_runs_isolation ON ordered_rollout_runs;
CREATE POLICY ordered_rollout_runs_isolation ON ordered_rollout_runs
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON ordered_rollout_runs TO trstctl_app;
CREATE UNIQUE INDEX IF NOT EXISTS ordered_rollout_runs_one_open_idx
    ON ordered_rollout_runs (tenant_id, rollout_id) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS ordered_rollout_runs_rollout_idx
    ON ordered_rollout_runs (tenant_id, rollout_id, started_at DESC);
