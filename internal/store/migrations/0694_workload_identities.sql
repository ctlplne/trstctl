-- What the Workload API and the host agents have handed out, and what a person
-- decided about it. kind 'identity' is one row for a SPIFFE ID on a host, with the
-- serials of its certificates that have not expired (newest first, so present and
-- previous are the first two). kind 'hold' is a SPIFFE ID that must not get a new
-- certificate (held), or was released (held false). kind 'host' says which set of
-- entries a host agent last reported it had taken.
-- Projections of spiffe.svid.issued, workload.identity.revoked and .released, and
-- workload.host.synced.
CREATE TABLE IF NOT EXISTS workload_identities (
    tenant_id       uuid        NOT NULL,
    kind            text        NOT NULL CHECK (kind IN ('identity', 'hold', 'host')),
    spiffe_id       text        NOT NULL DEFAULT '',
    host            text        NOT NULL DEFAULT '',
    serials         jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(serials) = 'array'),
    held            boolean     NOT NULL DEFAULT false,
    entry_digest    text        NOT NULL DEFAULT '',
    updated_by      text        NOT NULL DEFAULT '',
    reason          text        NOT NULL DEFAULT '',
    first_issued_at timestamptz,
    updated_at      timestamptz NOT NULL,
    event_sequence  bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, kind, spiffe_id, host)
);
ALTER TABLE workload_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE workload_identities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workload_identities_isolation ON workload_identities;
CREATE POLICY workload_identities_isolation ON workload_identities
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON workload_identities TO trstctl_app;
