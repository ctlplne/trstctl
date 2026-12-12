// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestCatalogChangesExplainListenersEnteringAndLeavingScope(t *testing.T) {
	_, inventory, _ := catalogFixture(1)
	svc := inventory.Services[0]
	cert := svc.Certificates[0]
	for _, action := range []string{"added", "removed"} {
		for _, removeService := range []bool{false, true} {
			empty := ApplicationCatalog{}
			if !removeService {
				empty.Services = []CatalogService{svc}
				empty.Services[0].Certificates = nil
			}
			from, to := empty, inventory
			if action == "removed" {
				from, to = to, from
			}
			got := CatalogChanges(from, to)
			found := map[string]string{}
			for _, change := range got {
				if change.Kind == "target_"+action && change.Service == svc.Service && change.IdentityID == cert.IdentityID {
					revision := change.After
					if action == "removed" {
						revision = change.Before
					}
					found[change.TargetID] = revision
				}
			}
			if len(found) != len(cert.Targets) || len(found) == 0 {
				t.Fatalf("%s, whole service %v: missing listener details %+v", action, removeService, got)
			}
			for _, target := range cert.Targets {
				if found[target.TargetID] != target.Revision {
					t.Fatalf("wrong target revision for %q", target.TargetID)
				}
			}
		}
	}
}

func TestApplicationCatalogPreservesLiteralEscapes(t *testing.T) {
	_, catalog, _ := catalogFixture(1)
	for _, label := range []string{"ref-" + string(rune(0)), `ref-\u0000`} {
		catalog.Services[0].BusinessImpact = label
		b, err := json.Marshal(catalog)
		if err != nil {
			t.Fatal(err)
		}
		var parsed ApplicationCatalog
		if err := DecodeApplicationCatalog(b, &parsed); strings.ContainsRune(label, 0) {
			if err == nil || catalog.Validate() == nil {
				t.Fatal("nul character accepted for persistence")
			}
		} else if err != nil || parsed.Validate() != nil || parsed.Services[0].BusinessImpact != label {
			t.Fatal("a literal backslash sequence changed")
		}
	}
}

func TestCatalogChangesAreIndependentOfInputOrder(t *testing.T) {
	inventory := func(first, second CatalogTarget) ApplicationCatalog {
		return ApplicationCatalog{Services: []CatalogService{{Service: "orders", Environment: "prod", OwnerID: "team", BusinessImpact: "checkout", Certificates: []CatalogCertificate{{IdentityID: "identity", Direction: "replace", ReviewID: "old", Fingerprint: "fingerprint", Targets: []CatalogTarget{first, second}}}}}}
	}
	east, west := CatalogTarget{"east", "1"}, CatalogTarget{"west", "1"}
	previous, next := inventory(east, west), inventory(west, east)
	if len(CatalogChanges(previous, next)) != 0 {
		t.Fatal("reordering was presented as a change")
	}
	c := &next.Services[0].Certificates[0]
	c.ReviewID = "new"
	c.Fingerprint = "older"
	c.Direction = "rollback"
	c.Targets[0] = CatalogTarget{"west", "2"}
	c.Targets[1] = CatalogTarget{"north", "1"}
	got := CatalogChanges(previous, next)
	var names []string
	for _, v := range got {
		names = append(names, v.Kind+" "+v.TargetID+" "+v.Before+" "+v.After)
	}
	want := []string{"certificate_changed  fingerprint older", "direction_changed  replace rollback", "review_changed  old new", "target_removed east 1 ", "target_added north  1", "target_changed west 1 2"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("incorrect changes: %q", names)
	}
}
