// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector/paloalto"
)

// The destinations of a rule are read once, not once for every server of the
// inventory: the work for one report must not grow with their product.
func TestTheDestinationsOfARuleAreReadOnce(t *testing.T) {
	rule := paloalto.InspectionRule{Vsys: "vsys1", Name: "inbound"}
	for d := range 200 {
		rule.Destinations = append(rule.Destinations, fmt.Sprintf("9.0.%d.0/24", d))
	}
	seen := make([]paloalto.ServerCertificate, 1000)
	for i := range seen {
		address := fmt.Sprintf("10.0.%d.%d:443", i/250, i%250+1)
		seen[i] = paloalto.ServerCertificate{Address: address, Name: address, Fingerprint: fmt.Sprintf("%064x", i)}
	}
	allocations := testing.AllocsPerRun(1, func() {
		paloalto.AssociateServers([]paloalto.InspectionRule{rule}, seen, time.Now(), time.Hour)
	})
	if limit := float64(10 * (len(seen) + len(rule.Destinations))); allocations > limit {
		t.Errorf("%.0f allocations for %d servers and %d destinations, want at most %.0f", allocations, len(seen), len(rule.Destinations), limit)
	}
}
