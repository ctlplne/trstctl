// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
)

func TestTenantPrivateEndpointCeiling(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ceiling []string
		request []string
		allowed bool
	}{
		{name: "unset ceiling", request: []string{"10.20.4.0/24"}},
		{name: "outside ceiling", ceiling: []string{"10.20.0.0/16"}, request: []string{"10.21.0.0/16"}},
		{name: "public range", ceiling: []string{"10.20.0.0/16"}, request: []string{"8.8.8.8/32"}},
		{name: "loopback", ceiling: []string{"127.0.0.1/32"}, request: []string{"127.0.0.1/32"}},
		{name: "inside ceiling", ceiling: []string{"10.20.0.0/16"}, request: []string{"10.20.4.0/24"}, allowed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &API{tenantPrivateEgressCeiling: tc.ceiling}
			err := a.validateTenantPrivateEgressCIDRs(tc.request)
			if (err == nil) != tc.allowed {
				t.Fatalf("ceiling check err=%v, allowed=%t", err, tc.allowed)
			}
		})
	}
}

func TestDiscoveryPrivateEndpointCeiling(t *testing.T) {
	a := &API{tenantPrivateEgressCeiling: []string{"10.20.0.0/16"}}
	for _, tc := range []struct {
		name    string
		cidr    string
		allowed bool
	}{
		{name: "inside ceiling", cidr: "10.20.4.0/24", allowed: true},
		{name: "outside ceiling", cidr: "10.21.0.0/16"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := json.Marshal(map[string]any{"provider": map[string]any{
				"allow_private_endpoint": true, "private_egress_cidrs": []string{tc.cidr},
			}})
			if err != nil {
				t.Fatal(err)
			}
			requested, err := a.discoveryPrivateEgressRequested(cfg)
			if requested != tc.allowed || (err == nil) != tc.allowed {
				t.Fatalf("requested=%t err=%v, allowed=%t", requested, err, tc.allowed)
			}
		})
	}
}

func TestPrivateEndpointCIDRsStayWithinPrivateNetworks(t *testing.T) {
	for _, cidr := range []string{"8.8.8.0/24", "0.0.0.0/1", "10.1.2.3/8"} {
		if err := validatePrivateEgressCIDRs([]string{cidr}); err == nil {
			t.Errorf("accepted a non-private or non-canonical private range: %s", cidr)
		}
	}
	for _, cidr := range []string{"10.20.0.0/16", "fc00::/7"} {
		if err := validatePrivateEgressCIDRs([]string{cidr}); err != nil {
			t.Errorf("rejected a canonical private range %s: %v", cidr, err)
		}
	}
}
