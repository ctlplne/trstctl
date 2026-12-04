// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

// TestC0091ServiceNowEnvBindingCanBeBoundToATenant proves the environment
// binding carries the tenant it is limited to.
func TestC0091ServiceNowEnvBindingCanBeBoundToATenant(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_SERVICENOW_INSTANCE_URL": "https://example.service-now.com",
		"TRSTCTL_SERVICENOW_TENANT_ID":    "11111111-1111-1111-1111-111111111111",
	}
	var sn ServiceNowITSM
	setServiceNowEnv(func(k string) string { return env[k] }, &sn)
	if len(sn.Bindings) != 1 || sn.Bindings[0].TenantID != env["TRSTCTL_SERVICENOW_TENANT_ID"] {
		t.Fatalf("bindings = %+v", sn.Bindings)
	}
}
