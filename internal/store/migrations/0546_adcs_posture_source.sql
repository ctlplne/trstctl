-- SPDX-License-Identifier: BUSL-1.1

-- AD CS posture is kept per discovery source (C0482).
--
-- The domain label comes from the CA names a relay reports, so two sources can
-- carry the same label ("unattributed" is the built-in case) and a relay
-- working one source could name another source's CA. Keyed by label alone,
-- one source's sweep replaced the other's templates and enrollment services.
-- The source is now part of the key: a sweep replaces only its own source's
-- rows. Rows recorded before this migration keep the empty source and are
-- replaced by the first sweep that reports their label.
ALTER TABLE adcs_template_posture
    ADD COLUMN IF NOT EXISTS source_id text NOT NULL DEFAULT '';
-- online-safe: these are small per-tenant read models (one row per observed
-- template or enrollment service, rebuilt from events on every sweep), so the
-- brief ACCESS EXCLUSIVE lock of re-keying them is bounded by a few thousand
-- rows. The populated before/after harness is
-- TestMigrationDataContentBackfills/0546_adcs_posture_rows_start_without_a_source.
ALTER TABLE adcs_template_posture
    DROP CONSTRAINT IF EXISTS adcs_template_posture_pkey;
-- online-safe: these are small per-tenant read models (one row per observed
-- template or enrollment service, rebuilt from events on every sweep), so the
-- brief ACCESS EXCLUSIVE lock of re-keying them is bounded by a few thousand
-- rows. The populated before/after harness is
-- TestMigrationDataContentBackfills/0546_adcs_posture_rows_start_without_a_source.
ALTER TABLE adcs_template_posture
    ADD PRIMARY KEY (tenant_id, source_id, domain, template);

ALTER TABLE adcs_enrollment_service_posture
    ADD COLUMN IF NOT EXISTS source_id text NOT NULL DEFAULT '';
-- online-safe: these are small per-tenant read models (one row per observed
-- template or enrollment service, rebuilt from events on every sweep), so the
-- brief ACCESS EXCLUSIVE lock of re-keying them is bounded by a few thousand
-- rows. The populated before/after harness is
-- TestMigrationDataContentBackfills/0546_adcs_posture_rows_start_without_a_source.
ALTER TABLE adcs_enrollment_service_posture
    DROP CONSTRAINT IF EXISTS adcs_enrollment_service_posture_pkey;
-- online-safe: these are small per-tenant read models (one row per observed
-- template or enrollment service, rebuilt from events on every sweep), so the
-- brief ACCESS EXCLUSIVE lock of re-keying them is bounded by a few thousand
-- rows. The populated before/after harness is
-- TestMigrationDataContentBackfills/0546_adcs_posture_rows_start_without_a_source.
ALTER TABLE adcs_enrollment_service_posture
    ADD PRIMARY KEY (tenant_id, source_id, domain, service);

COMMENT ON COLUMN adcs_template_posture.source_id IS
    'Discovery source whose sweep recorded this row; empty for rows recorded before posture was kept per source.';
COMMENT ON COLUMN adcs_enrollment_service_posture.source_id IS
    'Discovery source whose sweep recorded this row; empty for rows recorded before posture was kept per source.';
