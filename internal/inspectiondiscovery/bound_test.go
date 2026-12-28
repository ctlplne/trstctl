// SPDX-License-Identifier: BUSL-1.1

package inspectiondiscovery

import (
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/connector/paloalto"
)

// One report cannot grow the records without a limit, and says when it was cut.
func TestAReportIsCutAtItsLimitsAndSaysSo(t *testing.T) {
	var report Report
	for i := range MaxRules + 50 {
		rule := paloalto.InspectionRule{Name: fmt.Sprint(i), Destinations: make([]string, MaxDestinations+1),
			Certificates: make([]paloalto.InspectionCertificate, MaxRuleCertificates+1)}
		rule.Certificates[0].Names = make([]string, MaxNames+1)
		report.Rules = append(report.Rules, rule)
	}
	bounded, cut := Bounded(report)
	rule := bounded.Rules[0]
	if len(bounded.Rules) != MaxRules || len(rule.Destinations) != MaxDestinations || len(rule.Certificates) != MaxRuleCertificates ||
		len(rule.Certificates[0].Names) != MaxNames || !cut {
		t.Fatalf("%d rules, %v", len(bounded.Rules), cut)
	}
	if _, cut := Bounded(Report{Rules: []paloalto.InspectionRule{{Name: "one"}}}); cut {
		t.Fatal("a small report was cut")
	}
}
