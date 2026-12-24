-- SPDX-License-Identifier: BUSL-1.1

-- The certificate profile that an enrollment protocol applied when it issued a certificate. It
-- is projected from certificate.recorded events (AN-2); empty means unknown: a certificate
-- that no protocol issued, or one issued before this column. The column carries a constant
-- default, so existing rows are not rewritten.
ALTER TABLE certificates
    ADD COLUMN IF NOT EXISTS issuance_profile text NOT NULL DEFAULT '';
ALTER TABLE certificates
    DROP CONSTRAINT IF EXISTS certificates_issuance_profile_chk;
ALTER TABLE certificates
    ADD CONSTRAINT certificates_issuance_profile_chk
    CHECK (octet_length(issuance_profile) <= 256) NOT VALID;

-- The certificate read model orders every certificate fact through the same statement and row
-- metadata fences (0207/0312/0322/0473/0658): the profile is one of those facts.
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
    key_attestation,enrollment_protocol,key_bits,signature_algorithm,issuance_profile
ON certificates FOR EACH ROW EXECUTE FUNCTION certificate_metadata_order();

CREATE TRIGGER certificate_metadata_statement_order
BEFORE INSERT OR DELETE OR UPDATE OF id,tenant_id,owner_id,subject,sans,issuer,serial,
    fingerprint,key_algorithm,not_before,not_after,deployment_location,source,
    created_at,status,replaces_id,revoked_at,revocation_reason,renewed_at,
    issuance_idempotency_key,certificate_der,certificate_pem,issuance_response,
    issuance_request_binding,broker_issuance,key_origin,key_storage,key_exportable,
    key_generated_by,observed_by,observed_kind,last_seen_at,validity_anchor,
    issuing_external_ca_id,key_origin_derivation,key_origin_proof_event_id,
    key_attestation,enrollment_protocol,key_bits,signature_algorithm,issuance_profile
ON certificates FOR EACH STATEMENT EXECUTE FUNCTION certificate_metadata_statement_order();
