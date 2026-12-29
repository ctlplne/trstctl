-- SPDX-License-Identifier: BUSL-1.1
-- A revocation that trstctl gave up is not one that is still under way.
ALTER TABLE external_ca_order_notes DROP CONSTRAINT IF EXISTS external_ca_order_notes_revocation_check;
ALTER TABLE external_ca_order_notes ADD CONSTRAINT external_ca_order_notes_revocation_check
    CHECK (revocation IN ('', 'requested', 'revoked', 'by_hand', 'declined'));
