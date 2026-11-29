// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestManagedOfferingProviderTenantConfiguration(t *testing.T) {
	const tenantID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	cfg, err := Load(func(k string) string {
		if k == "TRSTCTL_MANAGED_OFFERING_PROVIDER_TENANT_ID" {
			return tenantID
		}
		return ""
	})
	if err != nil || cfg.Server.ManagedOfferingProviderTenantID != tenantID {
		t.Fatalf("provider tenant configuration = %q, err=%v", cfg.Server.ManagedOfferingProviderTenantID, err)
	}
	for _, invalid := range []string{"not-a-uuid", "  " + tenantID, strings.ToUpper(tenantID)} {
		cfg.Server.ManagedOfferingProviderTenantID = invalid
		if errs := validateServerConfig(cfg); len(errs) == 0 {
			t.Errorf("provider tenant %q passed validation", invalid)
		}
	}
}
