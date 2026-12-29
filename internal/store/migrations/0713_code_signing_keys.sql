-- SPDX-License-Identifier: BUSL-1.1
-- Code-signing keys made through the API, and keys that were exchanged for another. A key
-- named in the configuration has a row only once it was exchanged; its row then carries
-- no signer handle. Projected from codesign.key_created and codesign.key_retired, so a
-- rebuild restores it.
CREATE TABLE IF NOT EXISTS code_signing_keys (
    tenant_id      uuid        NOT NULL,
    key_id         text        NOT NULL CHECK (length(btrim(key_id)) BETWEEN 1 AND 200),
    algorithm      text        NOT NULL DEFAULT '',
    signer_handle  text        NOT NULL DEFAULT '',
    public_key_der bytea,
    created_by     text        NOT NULL DEFAULT '',
    created_at     timestamptz,
    replaces       text        NOT NULL DEFAULT '',
    retired_at     timestamptz,
    retired_by     text        NOT NULL DEFAULT '',
    retired_reason text        NOT NULL DEFAULT '' CHECK (length(retired_reason) <= 500),
    replaced_by    text        NOT NULL DEFAULT '',
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, key_id)
);

ALTER TABLE code_signing_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE code_signing_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS code_signing_keys_isolation ON code_signing_keys;
CREATE POLICY code_signing_keys_isolation ON code_signing_keys
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON code_signing_keys TO trstctl_app;
