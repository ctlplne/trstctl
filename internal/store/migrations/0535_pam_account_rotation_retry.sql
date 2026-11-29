-- SPDX-License-Identifier: BUSL-1.1

-- The expiry worker's retry schedule is operational queue state. Session
-- completion remains a projection of pam.session.account_rotation_queued.
CREATE TABLE IF NOT EXISTS pam_account_rotation_retries (
    tenant_id uuid NOT NULL,
    session_id uuid NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0 AND attempts <= 7),
    next_attempt_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, session_id),
    FOREIGN KEY (tenant_id, session_id) REFERENCES pam_sessions (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE pam_account_rotation_retries ENABLE ROW LEVEL SECURITY;
ALTER TABLE pam_account_rotation_retries FORCE ROW LEVEL SECURITY;
CREATE POLICY pam_account_rotation_retries_isolation ON pam_account_rotation_retries
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);

CREATE INDEX pam_account_rotation_retries_due_idx
    ON pam_account_rotation_retries (next_attempt_at, tenant_id, session_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON pam_account_rotation_retries TO trstctl_app;
