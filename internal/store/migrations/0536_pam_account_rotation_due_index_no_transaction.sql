-- migrate: no-transaction
-- Keep fair selection bounded on a large existing session table during upgrades.
CREATE INDEX CONCURRENTLY IF NOT EXISTS pam_sessions_account_rotation_due_idx
    ON pam_sessions (tenant_id, ended_at, id)
    WHERE account_rotation_provider <> '' AND account_rotation_command_id = '' AND ended_at IS NOT NULL;
