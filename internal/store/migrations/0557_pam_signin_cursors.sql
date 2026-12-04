-- N0064: when the previous sign-in collection of a PAM sign-in discovery source
-- ended. The MySQL collector cannot date a connection, so it dates one no
-- earlier than this; kept here, a restart no longer widens it back to the start
-- of the lookback. A worker cursor, not a read model: nothing replays it, and a
-- missing row only means "use the lookback start".
CREATE TABLE IF NOT EXISTS pam_signin_cursors (
    tenant_id    uuid        NOT NULL,
    source_id    text        NOT NULL CHECK (source_id <> ''),
    last_read_at timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, source_id)
);
ALTER TABLE pam_signin_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE pam_signin_cursors FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pam_signin_cursors_isolation ON pam_signin_cursors;
CREATE POLICY pam_signin_cursors_isolation ON pam_signin_cursors
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON pam_signin_cursors TO trstctl_app;
