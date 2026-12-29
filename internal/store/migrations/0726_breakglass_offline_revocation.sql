-- SPDX-License-Identifier: BUSL-1.1
-- The serial of a reconciled emergency certificate, and who asked the custodians to revoke it.
-- Written only by projections.

ALTER TABLE breakglass_offline_receipts ADD COLUMN IF NOT EXISTS serial text NOT NULL DEFAULT '';
ALTER TABLE breakglass_offline_receipts ADD COLUMN IF NOT EXISTS revocation_requested_at timestamptz;
ALTER TABLE breakglass_offline_receipts ADD COLUMN IF NOT EXISTS revocation_requested_by text NOT NULL DEFAULT '';
ALTER TABLE breakglass_offline_receipts ADD COLUMN IF NOT EXISTS revocation_note text NOT NULL DEFAULT '';
