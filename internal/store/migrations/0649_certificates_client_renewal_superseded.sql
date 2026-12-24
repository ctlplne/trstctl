-- SPDX-License-Identifier: BUSL-1.1
-- A certificate that its own client replaced stays active in rows recorded before the
-- projection began to supersede it, and so counts as expired for ever. Bring those rows to
-- the state that recording them again produces. A certificate of a protocol client (issuance key
-- protocol-issue: or k8s-auto:, except those of a crypto migration) is superseded by any
-- later certificate of the same tenant, protocol, subject and names whose lifetime began after
-- its half life, at the time of the first such recording. A certificate that a Kubernetes
-- Certificate object asked for is superseded by a later one of the same object, at the time of
-- the first such recording. A revoked certificate stays revoked, and a certificate that names
-- nobody is left alone.
--
-- The certificate table orders every write by tenant and event sequence. The write runs in
-- each tenant's scope at that tenant's latest recorded sequence, which marks no ordered
-- history as unknown that was not unknown before.
DO $$
DECLARE
    scoped uuid;
BEGIN
    FOR scoped IN
        SELECT DISTINCT tenant_id FROM certificates
         WHERE status = 'active' AND (issuance_idempotency_key LIKE 'protocol-issue:%' OR issuance_idempotency_key LIKE 'k8s-auto:%'
               OR fingerprint IN (SELECT fingerprint FROM kubernetes_certificate_provenance))
    LOOP
        PERFORM set_config('trstctl.tenant_id', scoped::text, true);
        PERFORM set_config('trstctl.certificate_projection_tenant', scoped::text, true);
        PERFORM set_config('trstctl.certificate_projection_sequence',
            coalesce((SELECT latest_sequence FROM certificate_metadata_watermarks WHERE tenant_id = scoped AND NOT unknown_write), 0)::text, true);

        WITH client AS MATERIALIZED (
            SELECT c.id, c.status, c.created_at, c.not_after, c.subject, c.sans,
                   CASE WHEN c.enrollment_protocol <> '' THEN c.enrollment_protocol
                        WHEN c.source LIKE 'protocol:%' THEN substr(c.source, 10) ELSE c.source END AS protocol,
                   CASE WHEN c.validity_anchor >= c.not_before AND c.validity_anchor < c.not_after THEN c.validity_anchor ELSE c.not_before END AS began
              FROM certificates c
             WHERE c.tenant_id = scoped AND c.not_before IS NOT NULL AND c.not_after > c.not_before
               AND (c.subject <> '' OR cardinality(c.sans) > 0)
               AND (c.issuance_idempotency_key LIKE 'protocol-issue:%' OR c.issuance_idempotency_key LIKE 'k8s-auto:%')
               AND c.issuance_idempotency_key NOT LIKE 'protocol-issue:pqc-migration:%'
               AND c.issuance_idempotency_key NOT LIKE 'protocol-issue:licensed-crypto-migration:%'
        ), replaced AS (
            SELECT p.id, min(n.created_at) AS at
              FROM client p JOIN client n ON n.subject = p.subject AND n.sans = p.sans AND n.protocol = p.protocol AND n.id <> p.id
             WHERE p.status = 'active' AND n.began >= p.began + (p.not_after - p.began) / 2
             GROUP BY p.id
        )
        UPDATE certificates SET status = 'superseded', renewed_at = replaced.at FROM replaced
         WHERE certificates.tenant_id = scoped AND certificates.id = replaced.id AND certificates.status = 'active';

        WITH held AS MATERIALIZED (
            SELECT DISTINCT pr.cluster_id, pr.certificate_uid, c.id, c.status, c.created_at,
                   CASE WHEN c.validity_anchor >= c.not_before AND c.validity_anchor < c.not_after THEN c.validity_anchor ELSE c.not_before END AS began
              FROM kubernetes_certificate_provenance pr JOIN certificates c ON c.tenant_id = pr.tenant_id AND c.fingerprint = pr.fingerprint
             WHERE pr.tenant_id = scoped AND c.not_before IS NOT NULL AND c.not_after > c.not_before
        ), replaced AS (
            SELECT old.id, min(newer.created_at) AS at
              FROM held old JOIN held newer USING (cluster_id, certificate_uid)
             WHERE old.status = 'active' AND newer.began > old.began
             GROUP BY old.id
        )
        UPDATE certificates SET status = 'superseded', renewed_at = replaced.at FROM replaced
         WHERE certificates.tenant_id = scoped AND certificates.id = replaced.id AND certificates.status = 'active';
    END LOOP;
    PERFORM set_config('trstctl.tenant_id', '', true);
    PERFORM set_config('trstctl.certificate_projection_tenant', '', true);
    PERFORM set_config('trstctl.certificate_projection_sequence', '', true);
END
$$;
