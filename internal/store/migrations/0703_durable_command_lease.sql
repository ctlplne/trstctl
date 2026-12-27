-- A command on the durable path runs with no transaction open, so its row has to say
-- whether an attempt is still at work on it. The attempt that runs it names itself
-- here and renews the time while it lives. A second request with the same key, on
-- this or another replica, waits while the time is ahead, and runs the command
-- itself once it has passed. NULL means that nobody holds the command.
ALTER TABLE idempotency_keys
    ADD COLUMN IF NOT EXISTS lease_holder     uuid,
    ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz;

-- A certificate that was taken back after a restore is also a way a serial number gets
-- into a CA's records.
ALTER TABLE ca_issued_certs DROP CONSTRAINT IF EXISTS ca_issued_event_provenance_shape;
ALTER TABLE ca_issued_certs ADD CONSTRAINT ca_issued_event_provenance_shape CHECK (
    (issuance_event_id IS NULL AND issuance_event_type IS NULL)
    OR (issuance_event_id IS NOT NULL AND issuance_event_id <> ''
        AND issuance_event_type IS NOT NULL AND issuance_event_type IN (
            'certificate.recorded', 'ca.certificate.issued',
            'ca.endentity.issued', 'edge.delegation.issued', 'tsa.certificate.registered',
            'ca.intermediate_csr.issued', 'ca.certificate.taken_back'))
) NOT VALID;
ALTER TABLE ca_issued_certs VALIDATE CONSTRAINT ca_issued_event_provenance_shape;
