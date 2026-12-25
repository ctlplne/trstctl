-- SPDX-License-Identifier: BUSL-1.1
-- A CA certificate that a managed CA signed for a key held outside trstctl is a serial in that
-- CA's ledger, bound to the ca.intermediate_csr.issued event that signed it. The ledger names the
-- events that may write a row; this adds that one.

ALTER TABLE ca_issued_certs DROP CONSTRAINT IF EXISTS ca_issued_event_provenance_shape;
ALTER TABLE ca_issued_certs ADD CONSTRAINT ca_issued_event_provenance_shape CHECK (
    (issuance_event_id IS NULL AND issuance_event_type IS NULL)
    OR (issuance_event_id IS NOT NULL AND issuance_event_id <> ''
        AND issuance_event_type IS NOT NULL AND issuance_event_type IN (
            'certificate.recorded', 'ca.certificate.issued',
            'ca.endentity.issued', 'edge.delegation.issued', 'tsa.certificate.registered',
            'ca.intermediate_csr.issued'))
) NOT VALID;
ALTER TABLE ca_issued_certs VALIDATE CONSTRAINT ca_issued_event_provenance_shape;
