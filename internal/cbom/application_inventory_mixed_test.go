// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"maps"
	"slices"
	"testing"
	"time"
)

// Compare a fixed list against a different inventory of the same size.
// The extra identity must never fill the hole left by the missing service.
func TestApplicationInventoryMixedFailuresAndRecovery(t *testing.T) {
	now, cat, rows := catalogFixture(9)
	cat.Services = cat.Services[:8]
	_, change, _ := changeFixture()
	approved := &cat.Services[2]
	approved.BusinessImpact = change.Services[2].BusinessImpact
	approved.Change = change.Services[2].Change
	decision := approved.Change.Report
	scope := cat.changeScope(*approved)
	decision.Approval.ScopeSHA256 = scope
	decision.Exception = &ChangeException{ID: "E-42", By: "operations", Reason: "Temporary client compatibility", ScopeSHA256: scope, At: now.Add(-time.Hour), ExpiresAt: now.Add(time.Minute)}
	_, storage, _ := storageCatalogFixture()
	s := &cat.Services[3]
	s.Assets, s.AssetReports = storage.Services[0].Assets, storage.Services[0].AssetReports
	key := &s.AssetReports[2].Observations[0]
	// An exact observation replay does not create another asset.
	db := &s.AssetReports[1]
	db.Observations = append(db.Observations, db.Observations[0])
	cat.Services[6].DependsOn = []ServiceRef{{Service: "api-5", Environment: "prod"}}

	check := func(label string, input []ApplicationReading, covered int, expected map[string]int) CatalogComparison {
		t.Helper()
		got, err := CompareInventory(now, cat, input)
		if err != nil {
			t.Fatal(err)
		}
		if got.Expected == nil || *got.Expected != 8 || len(got.Services) != 8 || len(got.Services[3].AssetChecks) != 5 {
			t.Fatalf("%s changed the approved scope of 8 services and 5 assets", label)
		}
		if got.Covered != covered {
			t.Fatalf("%s covered %d services, want %d", label, got.Covered, covered)
		}
		counts := map[string]int{}
		for _, g := range got.Gaps {
			counts[g.Service+"/"+g.IdentityID+"/"+g.Reason]++
		}
		state := "open"
		if len(expected) == 0 {
			state = "verified"
		}
		if got.State != state || !maps.Equal(counts, expected) {
			t.Fatalf("%s got %q %v, want %q %v", label, got.State, counts, state, expected)
		}
		t.Logf("%s, %d of 8 services covered, exact finding count %d, %s", label, covered, len(got.Gaps), got.State)
		return got
	}
	check("baseline", rows[:8], 8, nil)
	if _, err := CompareInventory(now, cat, append(slices.Clone(rows[:8]), rows[7])); err == nil {
		t.Fatal("two readings for one identity were allowed to compete")
	}

	rows[1].Owner.ID = "new-owner"
	decision.Exception.ExpiresAt = now
	key.ObservedAt = now.Add(-25 * time.Hour)
	v := rows[4].Verification
	v.Backends[2].State = "conflict"
	v.Verified = 2
	v.State = "open"
	rows[5].Destination.Status = "failed"
	extra := "/api-8-cert/unexpected_identity"
	issues := map[string]int{
		"api-0/api-0-cert/missing_identity":     1,
		"api-1/api-1-cert/owner_changed":        1,
		"api-2//exception_expired":              1,
		"api-3//asset_stale":                    1,
		"api-4/api-4-cert/conflict":             1,
		"api-4/api-4-cert/review_incomplete":    1,
		"api-5/api-5-cert/delivery_unconfirmed": 1,
		"api-6//dependency_open":                1,
		extra:                                   1,
	}
	readings := slices.Clone(rows[1:])
	slices.Reverse(readings)
	got := check("simultaneous failures", readings, 1, issues)
	for i, svc := range got.Services {
		if (i == 7 && svc.State != "verified") || (i != 7 && svc.State != "open") {
			t.Fatalf("%s assigned the wrong state %s", svc.Service, svc.State)
		}
	}
	if got.Services[2].Change == nil || got.Services[2].Change.Action != "reopen" || got.Services[4].VerifiedTargets != 2 || got.Services[6].VerifiedTargets != 3 {
		t.Fatal("a closed ticket or healthy consumer hid an unresolved change")
	}
	rows[5].Destination.Status = "verified"
	delete(issues, "api-5/api-5-cert/delivery_unconfirmed")
	delete(issues, "api-6//dependency_open")
	check("restore only the failed service and its consumer", readings, 3, issues)
	rows[1].Owner.ID = cat.Services[1].OwnerID
	decision.Exception = nil
	key.ObservedAt = now.Add(-time.Minute)
	v.Backends[2].State = "verified"
	v.Verified = 3
	v.State = "verified"
	check("expected list recovered with an extra identity", rows, 8, map[string]int{extra: 1})
	check("fully reconciled", rows[:8], 8, nil)
}
