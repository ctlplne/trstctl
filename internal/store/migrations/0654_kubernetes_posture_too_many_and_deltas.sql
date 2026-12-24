-- SPDX-License-Identifier: BUSL-1.1
-- A controller that holds more objects than one report may list says so (failure code too_many,
-- and how many objects it holds). The event for a section of certificate requests or native
-- certificates records only what changed since the recorded list, so the row also keeps when its
-- list was last recorded in full. A row without that time, as every earlier row, is recorded in
-- full by the next report. A row has a total only when it says too_many.
ALTER TABLE kubernetes_controller_posture
    ADD COLUMN total_resources integer CHECK (total_resources > 0),
    ADD COLUMN full_recorded_at timestamptz;

ALTER TABLE kubernetes_controller_posture DROP CONSTRAINT kubernetes_controller_posture_check;
ALTER TABLE kubernetes_controller_posture ADD CONSTRAINT kubernetes_controller_posture_check
    CHECK ((reconcile_complete AND failure_code = '' AND total_resources IS NULL) OR
           (NOT reconcile_complete AND failure_code IN ('not_reconciled', 'reconcile_failed') AND total_resources IS NULL) OR
           (NOT reconcile_complete AND failure_code = 'too_many' AND total_resources IS NOT NULL));
