-- SPDX-License-Identifier: BUSL-1.1
-- online-safe: a nullable column with no default leaves old rows untouched.
-- NULL means only the maximum request ID was recorded. An empty array
-- records that the complete read contained no issued requests for this CA.
ALTER TABLE adcs_retirements ADD COLUMN IF NOT EXISTS baseline_request_ids bigint[];
