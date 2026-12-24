-- SPDX-License-Identifier: BUSL-1.1
-- The rule that last refused an identity's certificate, taken from the audited
-- profile decision, so the identity can say why a request that was admitted could
-- not be signed. The sentence is trstctl's own profile check, never text of an
-- external system, and is kept to 512 bytes.
ALTER TABLE identities
    ADD COLUMN profile_refusal jsonb,
    ADD CONSTRAINT profile_refusal_bounded CHECK (
        profile_refusal IS NULL
        OR (jsonb_typeof(profile_refusal) = 'object'
            AND octet_length(profile_refusal ->> 'reason') BETWEEN 1 AND 512
            AND octet_length(profile_refusal ->> 'profile') BETWEEN 1 AND 256)
    );
