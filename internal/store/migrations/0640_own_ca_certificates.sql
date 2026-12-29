-- The certificates of the CAs that a deployment signs for itself: the built-in issuing
-- CA, the agent channel's CA and one SPIFFE CA per tenant. Their keys stay in the signer.
--
-- A certificate that nears its end is renewed for the same key. Replicas may each keep
-- their own copy of the certificate file, so the first one that renews records the new
-- certificate here and the others take it from here. Earlier certificates stay: leaves
-- name the exact certificate of their issuer, and it has to remain available.
--
-- Public certificates of the deployment, not tenant data: the table carries no tenant_id,
-- is not projected from the event log and is never changed by a tenant's offboarding. A
-- PostgreSQL backup carries it.
CREATE TABLE IF NOT EXISTS own_ca_certificates (
    signer_handle text        NOT NULL CHECK (signer_handle <> ''),
    fingerprint   text        NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    certificate   bytea       NOT NULL,
    not_after     timestamptz NOT NULL,
    recorded_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (signer_handle, fingerprint)
);

-- The application records certificates; it never changes or removes one.
GRANT SELECT, INSERT ON own_ca_certificates TO trstctl_app;
