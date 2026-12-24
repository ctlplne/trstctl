-- SPDX-License-Identifier: BUSL-1.1
-- migrate: no-transaction
-- Recording a certificate that a protocol client renews looks for the certificates of the same
-- client, by its names, that it replaces or that replaced it; and the warning sweep looks for
-- a newer one. The digests keep an entry small, because a subject can be longer than a btree
-- entry allows. The first alternative name is part of the key because many clients leave the
-- subject empty; the lookup compares the subject and every name as well. Row-level security
-- lets an index condition use only functions that cannot reveal a row, and md5 is one.
-- The certificates of one Kubernetes Certificate object are found by its UID.
-- An interrupted build leaves an invalid index, which the first statement removes on retry.
DROP INDEX CONCURRENTLY IF EXISTS certificates_client_renewal_idx;
CREATE INDEX CONCURRENTLY certificates_client_renewal_idx
    ON certificates (tenant_id, md5(subject), md5(CASE WHEN sans[1] IS NULL THEN '' ELSE sans[1] END), status, not_after);
DROP INDEX CONCURRENTLY IF EXISTS kubernetes_certificate_provenance_object_idx;
CREATE INDEX CONCURRENTLY kubernetes_certificate_provenance_object_idx
    ON kubernetes_certificate_provenance (tenant_id, cluster_id, certificate_uid);
