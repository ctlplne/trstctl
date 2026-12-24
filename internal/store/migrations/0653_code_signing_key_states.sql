-- SPDX-License-Identifier: BUSL-1.1
-- Whether a code-signing key may sign. A key is on unless a row says it was switched
-- off; the row stays after it is switched on again, so an older event replayed later
-- cannot undo the newer one. Projected from codesign.key_disabled and
-- codesign.key_enabled, so a rebuild restores it.
CREATE TABLE IF NOT EXISTS code_signing_key_states (
    tenant_id      uuid        NOT NULL,
    key_id         text        NOT NULL CHECK (length(btrim(key_id)) BETWEEN 1 AND 200),
    disabled       boolean     NOT NULL,
    reason         text        NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
    changed_by     text        NOT NULL DEFAULT '',
    changed_at     timestamptz NOT NULL,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, key_id)
);

ALTER TABLE code_signing_key_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE code_signing_key_states FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS code_signing_key_states_isolation ON code_signing_key_states;
CREATE POLICY code_signing_key_states_isolation ON code_signing_key_states
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON code_signing_key_states TO trstctl_app;
