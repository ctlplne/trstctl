-- SPDX-License-Identifier: BUSL-1.1

-- C0093, C0385: the proof binding now also covers the approval-gated
-- ephemeral and privileged-session routes, and records each spent TPM quote
-- challenge (route 'tpm-challenge': the digest of the challenge and the digest
-- of the one public key it was used with). The wider route list is added NOT
-- VALID, so no row is scanned under the DDL lock, then validated under a lock
-- that lets reads and writes continue. Every existing row already satisfies
-- it: the old list is a subset.
ALTER TABLE attested_proof_bindings DROP CONSTRAINT IF EXISTS attested_proof_bindings_route_check;
ALTER TABLE attested_proof_bindings
    ADD CONSTRAINT attested_proof_bindings_route_check
    CHECK (route IN ('broker', 'ssh', 'ephemeral', 'pam', 'tpm-challenge')) NOT VALID;
ALTER TABLE attested_proof_bindings VALIDATE CONSTRAINT attested_proof_bindings_route_check;
