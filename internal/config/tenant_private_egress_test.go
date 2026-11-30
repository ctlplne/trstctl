// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

func TestTenantPrivateEgressCeilingConfiguration(t *testing.T) {
	cfg, err := Load(func(key string) string {
		if key == "TRSTCTL_SERVER_TENANT_PRIVATE_EGRESS_CIDRS" {
			return "10.20.0.0/16,fd20::/16"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Server.TenantPrivateEgressCIDRs) != 2 || cfg.Server.TenantPrivateEgressCIDRs[0] != "10.20.0.0/16" {
		t.Fatalf("operator ceiling = %v", cfg.Server.TenantPrivateEgressCIDRs)
	}
	for _, raw := range []string{"8.8.8.8/32", "10.1.2.3/8", "0.0.0.0/0", "127.0.0.1/32", "::1/128"} {
		_, err := Load(func(key string) string {
			if key == "TRSTCTL_SERVER_TENANT_PRIVATE_EGRESS_CIDRS" {
				return raw
			}
			return ""
		})
		if err == nil || !strings.Contains(err.Error(), "server.tenant_private_egress_cidrs") {
			t.Fatalf("invalid ceiling %q: %v", raw, err)
		}
	}
}
