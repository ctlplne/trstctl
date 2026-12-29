-- A CA's refusal to revoke a certificate it issued, kept beside its other
-- answers: the certificate is still trusted, and the inventory says so.
-- A projection of external_ca.order_noted.
ALTER TABLE external_ca_order_notes DROP CONSTRAINT IF EXISTS external_ca_order_notes_kind_check;
ALTER TABLE external_ca_order_notes ADD CONSTRAINT external_ca_order_notes_kind_check
    CHECK (kind IN ('refused_certificate', 'answer', 'revocation_refused'));
