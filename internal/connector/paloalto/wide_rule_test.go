// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector/paloalto"
)

// A rule whose destination is a wide network covers every server of the
// inventory. It makes one line that counts them, not a line for each.
func TestAWideRuleMakesOneLineForItsServers(t *testing.T) {
	var rules []paloalto.InspectionRule
	for i := range 200 {
		rules = append(rules, paloalto.InspectionRule{Vsys: "vsys1", Name: fmt.Sprintf("r%d", i), Destinations: []string{"0.0.0.0/0"},
			Certificates: []paloalto.InspectionCertificate{{Object: "c", Fingerprint: fmt.Sprintf("%064x", 1)}}})
	}
	var seen []paloalto.ServerCertificate
	for i := range 2000 {
		address := fmt.Sprintf("10.0.%d.%d:443", i/250, i%250+1)
		seen = append(seen, paloalto.ServerCertificate{Address: address, Name: address, Fingerprint: fmt.Sprintf("%064x", i%2)})
	}
	lines := paloalto.AssociateServers(rules, seen, time.Now(), time.Hour)
	if len(lines) != 400 {
		t.Fatalf("%d lines for 200 rules", len(lines))
	}
	for _, line := range lines {
		if len(line.Servers) > 10 || line.ServerCount != 1000 {
			t.Fatalf("%d names of %d servers", len(line.Servers), line.ServerCount)
		}
	}
}
