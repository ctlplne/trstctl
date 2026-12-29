-- SPDX-License-Identifier: BUSL-1.1
-- Emergency certificates that a disconnected signer issued and that were reconciled later.
-- Written only by projecting breakglass.offline.recorded. Public facts only, no certificate key.

CREATE TABLE IF NOT EXISTS breakglass_offline_receipts (
    tenant_id       uuid        NOT NULL,
    request_id      text        NOT NULL CHECK (length(request_id) BETWEEN 1 AND 256),
    subject         text        NOT NULL,
    reason          text        NOT NULL DEFAULT '',
    requester       text        NOT NULL DEFAULT '',
    requester_named boolean     NOT NULL,
    approvals       text[]      NOT NULL,
    fingerprint     text        NOT NULL CHECK (length(fingerprint) <= 128),
    issued_at       timestamptz NOT NULL,
    not_after       timestamptz NOT NULL,
    event_sequence  bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, request_id)
);

ALTER TABLE breakglass_offline_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE breakglass_offline_receipts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS breakglass_offline_receipts_isolation ON breakglass_offline_receipts;
CREATE POLICY breakglass_offline_receipts_isolation ON breakglass_offline_receipts
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
CREATE INDEX IF NOT EXISTS breakglass_offline_receipts_fingerprint_idx
    ON breakglass_offline_receipts (tenant_id, fingerprint);
GRANT SELECT, INSERT, UPDATE, DELETE ON breakglass_offline_receipts TO trstctl_app;
