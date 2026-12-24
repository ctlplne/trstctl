-- A certificate that a scan or an agent found carries the key size and the signature algorithm of
-- the leaf, so a report can rate the key without the certificate bytes. Rows recorded before this
-- start with no size and no algorithm, and take both when the certificate is seen again.
ALTER TABLE certificates
    ADD COLUMN IF NOT EXISTS key_bits integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS signature_algorithm text NOT NULL DEFAULT '';
