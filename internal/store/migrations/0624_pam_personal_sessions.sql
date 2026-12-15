-- SPDX-License-Identifier: BUSL-1.1
-- Snapshots taken before this field existed restore a NULL. Only a
-- deliberate true at registration permits a personal session.
ALTER TABLE pam_targets ADD COLUMN allow_personal_sessions boolean DEFAULT false;
