-- SPDX-License-Identifier: BUSL-1.1
-- Keep the last complete inventory visible while a relay is paging. Use
-- separate rows so privacy erasure can reach each account and common name.
CREATE TABLE adcs_forest_read_pages (
    tenant_id uuid NOT NULL, forest_id uuid NOT NULL, read_id uuid NOT NULL,
    ca_config text NOT NULL, request_id bigint NOT NULL, serial text NOT NULL,
    template text NOT NULL, requester text NOT NULL, common_name text NOT NULL,
    not_after timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, forest_id, read_id, ca_config, request_id)
);
ALTER TABLE adcs_forest_read_pages ENABLE ROW LEVEL SECURITY;
ALTER TABLE adcs_forest_read_pages FORCE ROW LEVEL SECURITY;
CREATE POLICY adcs_forest_read_pages_isolation ON adcs_forest_read_pages
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON adcs_forest_read_pages TO trstctl_app;

-- The directory answers only the first page. NULL means the read did not
-- obtain a trust list, while [] is a successful read of an empty list.
ALTER TABLE adcs_forests
    ADD COLUMN read_trusts jsonb,
    ADD COLUMN read_trusts_at timestamptz,
    ADD COLUMN read_trust_error text NOT NULL DEFAULT '';

-- Older readers wrote every page directly to the live tables. Preserve
-- those rows and their last successful timestamp, but refuse to certify a
-- partial or rejected snapshot. A fresh, complete read clears the warning.
UPDATE adcs_forests
   SET failed_since = coalesce(failed_since, read_requested_at, ok_at, created_at),
       last_error = 'the previous inventory may be incomplete. Choose Read now',
       read_mode = CASE WHEN read_id IS NOT NULL THEN 'legacy' ELSE read_mode END
 WHERE removed_at IS NULL AND (
       read_id IS NOT NULL OR rows_rejected > 0 OR
       (read_page > 0 AND (ok_at IS NULL OR read_requested_at > ok_at)));

-- Previously this counter survived successful reads, including ones with
-- several pages. Only a read in progress needs the page number now.
UPDATE adcs_forests SET read_page = 0 WHERE read_id IS NULL AND read_page > 0;
