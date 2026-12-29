// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"
)

// An organization's reader of a shared installation learns nothing about the others.
func TestSystemReadoutKeepsOtherOrganizationsOut(t *testing.T) {
	since := time.Unix(100, 0)
	full := func() SystemReadout {
		return SystemReadout{
			Dependencies: []SystemDependency{
				{Name: "organizations", State: "degraded", Error: "2 organization(s) stopped", Since: &since, Shared: true, OthersOnly: true},
				{Name: "federation_import", State: "degraded", Error: "1 source tenant(s) held", Since: &since, Shared: true, OthersOnly: true},
				{Name: "signer", State: "failed", Error: "signer unreachable"},
			},
			Region: []SystemRegionPeer{{ID: "west", BehindRecords: 7, Held: []SystemHeldOrganization{{TenantID: "tenant-b", Reason: "sealed", FromRecord: 3}}}},
			Extensions: []SystemExtension{
				{Name: "other-ca", TenantID: "tenant-b"},
				{Name: "shared", Limits: []string{"net.dial only for a.example"}},
			},
		}
	}
	mine := full()
	mine.forTenant("tenant-a", false)
	for _, dependency := range mine.Dependencies[:2] {
		if !dependency.Ready || dependency.State != "ok" || dependency.Error != "" || dependency.Since != nil {
			t.Fatalf("another organization shows through %s: %+v", dependency.Name, dependency)
		}
	}
	if mine.Dependencies[2].Error == "" || mine.Dependencies[2].State != "failed" {
		t.Fatalf("an installation-wide failure was hidden: %+v", mine.Dependencies[2])
	}
	if !mine.OwnOrganizationOnly || len(mine.Region[0].Held) != 0 || mine.Region[0].BehindRecords != 0 {
		t.Fatalf("region = %+v", mine.Region[0])
	}
	if len(mine.Extensions) != 1 || mine.Extensions[0].Name != "shared" || mine.Extensions[0].Limits != nil {
		t.Fatalf("extensions = %+v", mine.Extensions)
	}

	held := full()
	held.forTenant("tenant-b", false)
	if held.Dependencies[1].State != "degraded" || len(held.Region[0].Held) != 1 || held.Region[0].Held[0].FromRecord != 0 {
		t.Fatalf("the held organization does not learn that it is held: %+v", held)
	}

	operator := full()
	operator.forTenant("tenant-a", true)
	if !strings.Contains(operator.Dependencies[0].Error, "2 organization") || len(operator.Region[0].Held) != 1 ||
		operator.Region[0].BehindRecords != 7 || len(operator.Extensions) != 2 || operator.OwnOrganizationOnly {
		t.Fatalf("operator view = %+v", operator)
	}
}
