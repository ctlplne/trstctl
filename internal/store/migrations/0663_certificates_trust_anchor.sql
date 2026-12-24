-- SPDX-License-Identifier: BUSL-1.1
-- A certificate that is known only from the trust store of a host is a root that the host trusts,
-- and no certificate in use. The projection records it as trust_anchor. Bring the rows recorded
-- before to the same state, except one that a network scan met at an address: a server uses it.
--
-- The certificate table orders every write by tenant and event sequence. The write runs in
-- each tenant's scope at that tenant's latest recorded sequence, which marks no ordered
-- history as unknown that was not unknown before.
DO $$
DECLARE
    scoped uuid;
BEGIN
    FOR scoped IN
        SELECT DISTINCT tenant_id FROM certificates WHERE status = 'active' AND source = 'discovery:agent:trust-store'
    LOOP
        PERFORM set_config('trstctl.tenant_id', scoped::text, true);
        PERFORM set_config('trstctl.certificate_projection_tenant', scoped::text, true);
        PERFORM set_config('trstctl.certificate_projection_sequence',
            coalesce((SELECT latest_sequence FROM certificate_metadata_watermarks WHERE tenant_id = scoped AND NOT unknown_write), 0)::text, true);
        UPDATE certificates c SET status = 'trust_anchor'
         WHERE c.tenant_id = scoped AND c.status = 'active' AND c.source = 'discovery:agent:trust-store'
           AND NOT EXISTS (SELECT 1 FROM discovery_findings f WHERE f.tenant_id = c.tenant_id AND f.fingerprint = c.fingerprint
                              AND f.kind = 'x509_certificate' AND f.provenance LIKE 'network%');
    END LOOP;
    PERFORM set_config('trstctl.tenant_id', '', true);
    PERFORM set_config('trstctl.certificate_projection_tenant', '', true);
    PERFORM set_config('trstctl.certificate_projection_sequence', '', true);
END
$$;
