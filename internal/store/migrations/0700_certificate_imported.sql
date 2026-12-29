-- SPDX-License-Identifier: BUSL-1.1
-- Only an authority certificate that somebody vouches for checks the old certificate of a
-- host, so the inventory has to say which certificates a person imported. Rows from before
-- hold no such fact: an import is what carries a label of its own, no issuance and no label
-- that trstctl, a host or a scan records under. The column is not ordered metadata, so the
-- certificate triggers do not watch it.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS imported boolean;

DO $$
DECLARE
    scoped uuid;
BEGIN
    FOR scoped IN SELECT DISTINCT tenant_id FROM certificates
    LOOP
        PERFORM set_config('trstctl.tenant_id', scoped::text, true);
        UPDATE certificates SET imported = true
         WHERE tenant_id = scoped AND issuance_idempotency_key = '' AND issuance_event_id = ''
           AND source NOT IN ('', 'issued', 'ca-signed', 'edge-delegation', 'lifecycle', 'pkisecret')
           AND source !~ '^(discovery:|host-adopted:|cloud-|cbom:|protocol|broker:|ephemeral:|external-ca:)';
    END LOOP;
    PERFORM set_config('trstctl.tenant_id', '', true);
END
$$;
