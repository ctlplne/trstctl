-- The CA's explanation page for a renewal window (RFC 9773 explanationURL), so an
-- operator can read why the CA asks for a renewal.
ALTER TABLE acme_upstream_ari ADD COLUMN explanation_url text NOT NULL DEFAULT '';
