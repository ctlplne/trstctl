-- 900013_record_conflicts.sql — second records at an occupied epoch (N0271).
--
-- succession_records holds one record per identity and epoch, so a second,
-- different record for an occupied epoch can never be stored there. That is
-- exactly what a compromised or rolled-back signer would produce, and it used
-- to be dropped with an insert error. It is kept here instead, as signed, so
-- the misissuance monitor can compare it with the stored record and name the
-- signers. Rows are evidence: they are added, never changed.

CREATE TABLE succession_record_conflicts (
    tenant_id     uuid   NOT NULL,
    identity_id   text   NOT NULL,
    epoch         bigint NOT NULL,
    record_sha256 bytea  NOT NULL,
    record        bytea  NOT NULL,
    origin        text   NOT NULL,
    observed_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, identity_id, epoch, record_sha256)
);

ALTER TABLE succession_record_conflicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE succession_record_conflicts FORCE ROW LEVEL SECURITY;

CREATE POLICY succession_record_conflicts_isolation ON succession_record_conflicts
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);

GRANT SELECT, INSERT ON succession_record_conflicts TO trstctl_app;
