-- SPDX-License-Identifier: BUSL-1.1

-- N0025: a SPIRE upstream JWT key is bound to the trust domain, CA authority
-- and upstream standing approval its publisher held when it published, and a
-- key can be revoked. Rows published before this migration carry none of
-- that and cannot be attributed to exactly one trust domain from the table
-- alone, so they keep trust_domain = '' and are not served until the SPIRE
-- server publishes the key again under an approval. A replay of the older
-- spiffe.upstream_jwt_key.published events rebuilds the same state.
ALTER TABLE spiffe_upstream_jwt_keys
    ADD COLUMN IF NOT EXISTS trust_domain  text NOT NULL DEFAULT '' CHECK (length(trust_domain) <= 255),
    ADD COLUMN IF NOT EXISTS ca_id         text NOT NULL DEFAULT '' CHECK (length(ca_id) <= 64),
    ADD COLUMN IF NOT EXISTS approval_id   text NOT NULL DEFAULT '' CHECK (length(approval_id) <= 64),
    ADD COLUMN IF NOT EXISTS revoked_at    timestamptz,
    ADD COLUMN IF NOT EXISTS revoked_by    text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS revoke_reason text NOT NULL DEFAULT '' CHECK (length(revoke_reason) <= 1024);
