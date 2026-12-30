-- SPDX-License-Identifier: BUSL-1.1
-- A pre-transfer tenant worker can make external calls after a SELECT
-- alone. Keep its selectors, claims and writes away from this work. The
-- existing tenant policies still apply to workers with the new protocol.
CREATE POLICY cmdbsync_worker_protocol ON cmdb_sync_instances AS RESTRICTIVE TO trstctl_app
    USING (current_setting('trstctl.work_schedule', true) = 'explicit-v1')
    WITH CHECK (current_setting('trstctl.work_schedule', true) = 'explicit-v1');
CREATE POLICY cmdbsync_worker_protocol ON cmdb_sync_credentials AS RESTRICTIVE TO trstctl_app
    USING (current_setting('trstctl.work_schedule', true) = 'explicit-v1')
    WITH CHECK (current_setting('trstctl.work_schedule', true) = 'explicit-v1');
CREATE POLICY cmdbsync_worker_protocol ON outbox AS RESTRICTIVE TO trstctl_app
    USING (destination <> 'cmdb_sync.pass' OR current_setting('trstctl.work_schedule', true) = 'explicit-v1')
    WITH CHECK (destination <> 'cmdb_sync.pass' OR current_setting('trstctl.work_schedule', true) = 'explicit-v1');
