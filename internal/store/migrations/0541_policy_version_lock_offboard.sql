-- SPDX-License-Identifier: BUSL-1.1

-- Tenant offboarding clears operational policy-version lock rows under RLS.
GRANT DELETE ON policy_version_tenant_locks TO trstctl_app;
