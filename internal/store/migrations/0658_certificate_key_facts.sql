-- SPDX-License-Identifier: BUSL-1.1

-- A certificate that a scan or an agent found carries the key size and the signature algorithm of
-- the leaf, so a report can rate the key without the certificate bytes. Rows recorded before this
-- start with no size and no algorithm, and take both when the certificate is seen again.
ALTER TABLE certificates
    ADD COLUMN IF NOT EXISTS key_bits integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS signature_algorithm text NOT NULL DEFAULT '';

-- Both are facts of the certificate, which the read model orders by event like the others
-- (0473).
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
    key_attestation,enrollment_protocol,key_bits,signature_algorithm
ON certificates FOR EACH ROW EXECUTE FUNCTION certificate_metadata_order();

CREATE TRIGGER certificate_metadata_statement_order
BEFORE INSERT OR DELETE OR UPDATE OF id,tenant_id,owner_id,subject,sans,issuer,serial,
    fingerprint,key_algorithm,not_before,not_after,deployment_location,source,
    created_at,status,replaces_id,revoked_at,revocation_reason,renewed_at,
    issuance_idempotency_key,certificate_der,certificate_pem,issuance_response,
    issuance_request_binding,broker_issuance,key_origin,key_storage,key_exportable,
    key_generated_by,observed_by,observed_kind,last_seen_at,validity_anchor,
    issuing_external_ca_id,key_origin_derivation,key_origin_proof_event_id,
    key_attestation,enrollment_protocol,key_bits,signature_algorithm
ON certificates FOR EACH STATEMENT EXECUTE FUNCTION certificate_metadata_statement_order();
