-- SPDX-License-Identifier: BUSL-1.1
-- The legal holds on a session recording as rows: a person's, a case's, or the
-- one that was there before holds were rows (empty case and subject). The
-- recording is held while one row is left. Projected from
-- pam.session.recording_hold_added and _removed.
CREATE TABLE IF NOT EXISTS pam_recording_holds (
    tenant_id uuid NOT NULL,
    session_id uuid NOT NULL,
    case_id text NOT NULL DEFAULT '',
    subject text NOT NULL DEFAULT '',
    reason text NOT NULL,
    placed_by text NOT NULL,
    placed_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, session_id, case_id, subject)
);
ALTER TABLE pam_recording_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE pam_recording_holds FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pam_recording_holds_isolation ON pam_recording_holds;
CREATE POLICY pam_recording_holds_isolation ON pam_recording_holds
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON pam_recording_holds TO trstctl_app;
