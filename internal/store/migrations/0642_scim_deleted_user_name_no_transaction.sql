-- SPDX-License-Identifier: BUSL-1.1
-- migrate: no-transaction
-- A person whom the directory deleted no longer holds their user name: RFC 7644 lets a
-- directory create them again, and someone who is hired again can come back under a new
-- login subject with the same user name. A person who was only deactivated keeps it.
--
-- The new index is built beside the old one, so names stay unique throughout. An
-- interrupted build leaves an invalid index, which the first statement removes on retry.
DROP INDEX CONCURRENTLY IF EXISTS tenant_members_scim_live_user_name_idx;
CREATE UNIQUE INDEX CONCURRENTLY tenant_members_scim_live_user_name_idx
    ON tenant_members (tenant_id, lower(scim_identity->>'user_name'))
    WHERE scim_identity IS NOT NULL AND offboard_reason <> 'scim delete';
DROP INDEX CONCURRENTLY IF EXISTS tenant_members_scim_user_name_idx;
