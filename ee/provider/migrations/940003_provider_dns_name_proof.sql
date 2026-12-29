-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- Whether the TXT record that proves a customer's domain was there at the last check, since
-- when, and, for a name permitted without it, the provider's reason.
ALTER TABLE provider_dns_names ADD COLUMN IF NOT EXISTS proven boolean NOT NULL DEFAULT false;
ALTER TABLE provider_dns_names ADD COLUMN IF NOT EXISTS proof_since timestamptz;
ALTER TABLE provider_dns_names ADD COLUMN IF NOT EXISTS unproven_reason text NOT NULL DEFAULT '';
