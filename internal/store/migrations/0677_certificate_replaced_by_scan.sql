-- A scan that reads a certificate at an address shows that the address no longer serves
-- the one it read before. The older record keeps where and when that happened, and the
-- certificate that took its place may carry the owner of the old one as a proposal.
-- Projected from certificate.presence.changed events.
ALTER TABLE certificates
    ADD COLUMN IF NOT EXISTS replaced_at_address text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS replaced_at timestamptz,
    ADD COLUMN IF NOT EXISTS replaced_by_fingerprint text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS proposed_owner_id uuid;

-- These are certificate facts like the others, so they go through the same order fences.
DROP TRIGGER certificate_metadata_order ON certificates;
DROP TRIGGER certificate_metadata_statement_order ON certificates;

CREATE TRIGGER certificate_metadata_order
BEFORE INSERT OR UPDATE OF id,tenant_id,owner_id,subject,sans,issuer,serial,
    fingerprint,key_algorithm,not_before,not_after,deployment_location,source,
    created_at,status,replaces_id,revoked_at,revocation_reason,renewed_at,
    issuance_idempotency_key,certificate_der,certificate_pem,issuance_response,
    issuance_request_binding,broker_issuance,key_origin,key_storage,key_exportable,
    key_generated_by,observed_by,observed_kind,last_seen_at,validity_anchor,
    issuing_external_ca_id,key_origin_derivation,key_origin_proof_event_id,
    key_attestation,enrollment_protocol,key_bits,signature_algorithm,issuance_profile,
    replaced_at_address,replaced_at,replaced_by_fingerprint,proposed_owner_id
ON certificates FOR EACH ROW EXECUTE FUNCTION certificate_metadata_order();

CREATE TRIGGER certificate_metadata_statement_order
BEFORE INSERT OR DELETE OR UPDATE OF id,tenant_id,owner_id,subject,sans,issuer,serial,
    fingerprint,key_algorithm,not_before,not_after,deployment_location,source,
    created_at,status,replaces_id,revoked_at,revocation_reason,renewed_at,
    issuance_idempotency_key,certificate_der,certificate_pem,issuance_response,
    issuance_request_binding,broker_issuance,key_origin,key_storage,key_exportable,
    key_generated_by,observed_by,observed_kind,last_seen_at,validity_anchor,
    issuing_external_ca_id,key_origin_derivation,key_origin_proof_event_id,
    key_attestation,enrollment_protocol,key_bits,signature_algorithm,issuance_profile,
    replaced_at_address,replaced_at,replaced_by_fingerprint,proposed_owner_id
ON certificates FOR EACH STATEMENT EXECUTE FUNCTION certificate_metadata_statement_order();
