-- SPDX-License-Identifier: BUSL-1.1
-- A pre-transfer tenant worker can make external calls after a SELECT
-- alone. Keep its selectors, claims and writes away from this work. The
-- existing tenant policies still apply to workers with the new protocol.
CREATE POLICY adcsforests_worker_protocol ON adcs_forests AS RESTRICTIVE TO trstctl_app
    USING (current_setting('trstctl.work_schedule', true) = 'explicit-v1')
    WITH CHECK (current_setting('trstctl.work_schedule', true) = 'explicit-v1');
CREATE POLICY adcsforests_worker_protocol ON outbox AS RESTRICTIVE TO trstctl_app
    USING (destination <> 'adcs.forest_read' OR current_setting('trstctl.work_schedule', true) = 'explicit-v1')
    WITH CHECK (destination <> 'adcs.forest_read' OR current_setting('trstctl.work_schedule', true) = 'explicit-v1');
