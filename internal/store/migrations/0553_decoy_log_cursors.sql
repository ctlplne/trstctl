-- C0489/N0183: where the refused decoy sign-in watcher stopped in each
-- PostgreSQL provider's jsonlog. The watcher writes it after every read, so a
-- restart or leader change resumes there instead of re-reading the current log
-- from offset 0. A worker cursor, not a read model: nothing replays it, and a
-- missing row only means "start at the beginning of the current log".
CREATE TABLE IF NOT EXISTS decoy_log_cursors (
    tenant_id   uuid        NOT NULL,
    provider_id text        NOT NULL CHECK (provider_id <> ''),
    log_file    text        NOT NULL,
    log_offset  bigint      NOT NULL CHECK (log_offset >= 0),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, provider_id)
);
ALTER TABLE decoy_log_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE decoy_log_cursors FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS decoy_log_cursors_isolation ON decoy_log_cursors;
CREATE POLICY decoy_log_cursors_isolation ON decoy_log_cursors
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON decoy_log_cursors TO trstctl_app;
