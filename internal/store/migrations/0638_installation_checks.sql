-- SPDX-License-Identifier: BUSL-1.1
-- One current observation per identity. A signed installation check reports
-- what the host is already serving. It never substitutes a deployment receipt.
-- renewal_key is the operator's reviewed choice for the next renewal:
-- 'unchanged' keeps the requester's key and leaves automation off;
-- 'host_generated' lets the enrolled host agent create a new key at renewal.
CREATE TABLE IF NOT EXISTS installation_checks (
    tenant_id       uuid NOT NULL,
    identity_id     uuid NOT NULL,
    check_id        uuid NOT NULL,
    certificate_id  uuid NOT NULL,
    fingerprint     text NOT NULL,
    target_id       uuid NOT NULL,
    target_revision text NOT NULL,
    agent_id        uuid NOT NULL,
    connector       text NOT NULL,
    verify_address  text NOT NULL,
    server_name     text NOT NULL,
    renewal_key     text NOT NULL CHECK (renewal_key IN ('unchanged', 'host_generated')),
    requested_by    text NOT NULL,
    review_sha256   text NOT NULL,
    request_sha256  text NOT NULL,
    requested_at    timestamptz NOT NULL,
    status          text NOT NULL,
    observed_at     timestamptz,
    evidence_digest text NOT NULL DEFAULT '',
    failure_code    text NOT NULL DEFAULT '',
    event_sequence  bigint NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, identity_id),
    CHECK ((status = 'queued' AND observed_at IS NULL AND failure_code = '' AND evidence_digest = '')
        OR (status = 'verified' AND observed_at IS NOT NULL AND failure_code = '' AND evidence_digest <> '')
        OR (status = 'failed' AND observed_at IS NULL AND failure_code <> '' AND evidence_digest = ''))
);
-- Answers and reads find a check by its ID. The primary key is the only
-- arbiter of the projection's upsert, so this index is not unique.
CREATE INDEX IF NOT EXISTS installation_checks_check_idx ON installation_checks (tenant_id, check_id);
ALTER TABLE installation_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE installation_checks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS installation_checks_isolation ON installation_checks;
CREATE POLICY installation_checks_isolation ON installation_checks
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON installation_checks TO trstctl_app;
