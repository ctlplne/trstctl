-- A move of every certificate that one authority issued: the sites an operator reviewed,
-- each with the exact endpoint binding request and preview fingerprint it is held to, and
-- what creating that binding last answered. Progress after that is read from the identity
-- and its delivery receipts, never stored here.
-- Projections of issuer.move.started and issuer.move.site_recorded.
CREATE TABLE IF NOT EXISTS issuer_moves (
    tenant_id      uuid        NOT NULL,
    id             uuid        NOT NULL,
    authority      text        NOT NULL,
    issuer_name    text        NOT NULL,
    created_by     text        NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL,
    sites          jsonb       NOT NULL CHECK (jsonb_typeof(sites) = 'array'),
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS issuer_moves_newest_idx ON issuer_moves (tenant_id, created_at DESC, id);
ALTER TABLE issuer_moves ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer_moves FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS issuer_moves_isolation ON issuer_moves;
CREATE POLICY issuer_moves_isolation ON issuer_moves
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON issuer_moves TO trstctl_app;
