-- SPDX-License-Identifier: BUSL-1.1
-- The record of each copy of a private key that was made for a destination: when, for whom and
-- for which agent, with digests only. Written only by projecting events. The sealed bytes are in
-- ordered_rollout_sealed_copies below: working data that is no event, no snapshot and no export,
-- and is deleted as soon as the destination has used it.

CREATE TABLE IF NOT EXISTS ordered_rollout_key_copies (
    tenant_id      uuid        NOT NULL,
    run_id         text        NOT NULL,
    destination_id text        NOT NULL,
    rollout_id     text        NOT NULL,
    agent_id       text        NOT NULL,
    fingerprint    text        NOT NULL,
    offer_sha256   text        NOT NULL,
    sealed_sha256  text        NOT NULL,
    made_at        timestamptz NOT NULL,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, run_id, destination_id)
);

ALTER TABLE ordered_rollout_key_copies ENABLE ROW LEVEL SECURITY;
ALTER TABLE ordered_rollout_key_copies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ordered_rollout_key_copies_isolation ON ordered_rollout_key_copies;
CREATE POLICY ordered_rollout_key_copies_isolation ON ordered_rollout_key_copies
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON ordered_rollout_key_copies TO trstctl_app;

CREATE TABLE IF NOT EXISTS ordered_rollout_sealed_copies (
    tenant_id      uuid        NOT NULL,
    run_id         text        NOT NULL,
    destination_id text        NOT NULL,
    -- The agent's sealed copy, sealed once more with the organization's key.
    sealed         bytea       NOT NULL CHECK (octet_length(sealed) <= 65536),
    PRIMARY KEY (tenant_id, run_id, destination_id)
);

ALTER TABLE ordered_rollout_sealed_copies ENABLE ROW LEVEL SECURITY;
ALTER TABLE ordered_rollout_sealed_copies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ordered_rollout_sealed_copies_isolation ON ordered_rollout_sealed_copies;
CREATE POLICY ordered_rollout_sealed_copies_isolation ON ordered_rollout_sealed_copies
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON ordered_rollout_sealed_copies TO trstctl_app;
