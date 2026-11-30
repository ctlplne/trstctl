// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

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
