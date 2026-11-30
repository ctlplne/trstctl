// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

func TestPrivateEndpointDialOptionsKeepOnlyPrivateRanges(t *testing.T) {
	opts, err := privateEgressSafeClientOptions([]string{"8.8.8.0/24", "10.20.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.AllowPrivateCIDRs) != 1 || opts.AllowPrivateCIDRs[0].String() != "10.20.0.0/16" {
		t.Fatalf("private endpoint dial options = %v, want the private range only", opts.AllowPrivateCIDRs)
	}
}

func TestTenantPrivateEndpointDeliveryUsesCurrentCeiling(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ceiling []string
		cidrs   []string
		allowed bool
	}{
		{name: "unset ceiling", cidrs: []string{"10.20.4.0/24"}},
		{name: "narrowed ceiling", ceiling: []string{"10.21.0.0/16"}, cidrs: []string{"10.20.4.0/24"}},
		{name: "stored public range", ceiling: []string{"10.20.0.0/16"}, cidrs: []string{"8.8.8.8/32"}},
		{name: "approved range", ceiling: []string{"10.20.0.0/16"}, cidrs: []string{"10.20.4.0/24"}, allowed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := tenantPrivateEgressSafeClientOptions(tc.cidrs, tc.ceiling)
			if (err == nil) != tc.allowed {
				t.Fatalf("delivery ceiling check err=%v, allowed=%t", err, tc.allowed)
			}
			if tc.allowed && len(opts.AllowPrivateCIDRs) != 1 {
				t.Fatalf("delivery prefixes = %v", opts.AllowPrivateCIDRs)
			}
		})
	}
}
