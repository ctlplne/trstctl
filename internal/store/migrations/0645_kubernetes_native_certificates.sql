-- SPDX-License-Identifier: BUSL-1.1
-- The controller in a cluster also reports trstctl's own Certificate objects.
ALTER TABLE kubernetes_controller_posture DROP CONSTRAINT kubernetes_controller_posture_capability_check;
ALTER TABLE kubernetes_controller_posture ADD CONSTRAINT kubernetes_controller_posture_capability_check
    CHECK (capability IN ('certificate-signing-requests', 'trust-bundles', 'cert-manager-certificate-requests', 'native-certificates'));
