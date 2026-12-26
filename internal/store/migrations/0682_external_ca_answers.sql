-- What a configured external CA last answered. One row per order that the CA refused, made
-- wait, or answered with a certificate that breaks the certificate rule, and one row per CA
-- for the last connection check. Neither holds a credential: the text is the CA's sentence
-- with everything that was sent to it removed.
-- Projections of external_ca.order_noted, external_ca.order_retry_allowed,
-- external_ca.orders_cleared, external_ca.refused_certificate_revoked and
-- external_ca.checked.
CREATE TABLE IF NOT EXISTS external_ca_order_notes (
    tenant_id      uuid        NOT NULL,
    operation_key  text        NOT NULL,
    authority_id   text        NOT NULL,
    identity_id    text        NOT NULL DEFAULT '',
    kind           text        NOT NULL CHECK (kind IN ('refused_certificate', 'answer')),
    detail         text        NOT NULL,
    serial         text        NOT NULL DEFAULT '',
    revocation     text        NOT NULL DEFAULT '' CHECK (revocation IN ('', 'requested', 'revoked', 'by_hand')),
    generation     integer     NOT NULL DEFAULT 0 CHECK (generation >= 0),
    retry_allowed  boolean     NOT NULL DEFAULT false,
    noted_at       timestamptz NOT NULL,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, operation_key)
);
CREATE INDEX IF NOT EXISTS external_ca_order_notes_identity_idx
    ON external_ca_order_notes (tenant_id, identity_id, noted_at DESC);
ALTER TABLE external_ca_order_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE external_ca_order_notes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS external_ca_order_notes_isolation ON external_ca_order_notes;
CREATE POLICY external_ca_order_notes_isolation ON external_ca_order_notes
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON external_ca_order_notes TO trstctl_app;

CREATE TABLE IF NOT EXISTS external_ca_checks (
    tenant_id      uuid        NOT NULL,
    authority_id   text        NOT NULL,
    ok             boolean     NOT NULL,
    reason         text        NOT NULL,
    checked_at     timestamptz NOT NULL,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, authority_id)
);
ALTER TABLE external_ca_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE external_ca_checks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS external_ca_checks_isolation ON external_ca_checks;
CREATE POLICY external_ca_checks_isolation ON external_ca_checks
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON external_ca_checks TO trstctl_app;
