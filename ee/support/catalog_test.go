// SPDX-License-Identifier: LicenseRef-trstctl-EE

package support

import (
	"testing"

	"trstctl.com/trstctl/internal/license"
)

func TestCatalogNamesEveryTierTargetAndService(t *testing.T) {
	c := Catalog(license.ModeEnabled)
	tiers := map[string]bool{}
	for _, tier := range c.Tiers {
		if tier.Name == "" || tier.Coverage == "" || tier.InitialResponseSLA == "" || tier.UpdateCadenceSLA == "" ||
			tier.Escalation == "" || tier.LicenseMode != license.ModeEnabled || tier.ContractBoundary == "" {
			t.Errorf("support tier incomplete: %+v", tier)
		}
		tiers[tier.ID] = true
	}
	targets := map[string]bool{}
	for _, target := range c.SLATargets {
		if target.AppliesTo == "" || target.InitialResponseSLA == "" || target.UpdateCadenceSLA == "" ||
			target.TargetRestore == "" || target.Escalation == "" {
			t.Errorf("SLA target incomplete: %+v", target)
		}
		targets[target.Severity] = true
	}
	services := map[string]bool{}
	for _, service := range c.ProfessionalServices {
		if service.Name == "" || service.EngagementModel == "" || len(service.Deliverables) < 3 {
			t.Errorf("professional service incomplete: %+v", service)
		}
		services[service.ID] = true
	}
	for _, id := range []string{"business-hours", "24x7-production"} {
		if !tiers[id] {
			t.Errorf("support tier %s missing", id)
		}
	}
	for _, severity := range []string{"P1", "P2", "P3"} {
		if !targets[severity] {
			t.Errorf("SLA target %s missing", severity)
		}
	}
	for _, id := range []string{"deployment-architecture", "migration-readiness", "incident-retainer"} {
		if !services[id] {
			t.Errorf("professional service %s missing", id)
		}
	}
}
