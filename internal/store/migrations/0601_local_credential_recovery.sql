-- A receipt records that one credential revision ended earlier browser sessions.
-- Its runtime effects survive a projection rebuild. Replaying the event must
-- preserve sessions and failure counters created after the original recovery.
CREATE TABLE local_credential_recovery_receipts (
    tenant_id uuid NOT NULL,
    recovery_hash text NOT NULL,
    PRIMARY KEY (tenant_id, recovery_hash)
);
ALTER TABLE local_credential_recovery_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE local_credential_recovery_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY local_recovery_isolation ON local_credential_recovery_receipts
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, DELETE ON local_credential_recovery_receipts TO trstctl_app;
