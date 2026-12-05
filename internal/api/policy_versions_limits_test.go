// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

func TestPolicyVersionBudgetBoundsNewModulesAndHistory(t *testing.T) {
	state := &policyVersionState{items: map[string]*policyVersionResponse{}}
	if err := checkPolicyVersionBudget(state, strings.Repeat("a", policyVersionMaxModuleBytes)); err != nil {
		t.Fatalf("module at the limit: %v", err)
	}
	if err := checkPolicyVersionBudget(state, strings.Repeat("a", policyVersionMaxModuleBytes+1)); err == nil {
		t.Fatal("module above the limit was accepted")
	}
	for i := 0; i < policyVersionMaxPerTenant-1; i++ {
		state.order = append(state.order, "version")
	}
	if err := checkPolicyVersionBudget(state, "package trstctl.policy"); err == nil {
		t.Fatal("version beyond the tenant limit was accepted")
	}
}

func TestPolicyRollbackReusesMatchingVersion(t *testing.T) {
	state := &policyVersionState{items: map[string]*policyVersionResponse{
		"current": {ID: "current", Kind: "lifecycle", ModuleSHA256: "current-hash"},
		"prior":   {ID: "prior", Kind: "lifecycle", ModuleSHA256: "prior-hash"},
	}, order: []string{"current", "prior"}}
	if id := policyRollbackTargetID(state, "current", "lifecycle", "prior-hash"); id != "prior" {
		t.Fatalf("rollback target = %q, want retained version", id)
	}
	if id := policyRollbackTargetID(state, "current", "lifecycle", "unknown"); id != "" {
		t.Fatalf("new rollback target = %q, want empty", id)
	}
}

// C0097: replay never refuses history. A tenant whose versions predate the
// limits folds without error, keeps the active text, withholds older text
// past the retained budget (each withheld version still names the event that
// holds it), and is still refused new versions while over the limit.
func TestPolicyVersionReplayKeepsRetainedStateBounded(t *testing.T) {
	state := &policyVersionState{items: map[string]*policyVersionResponse{}, activeByKind: map[string]string{}}
	total := policyVersionMaxPerTenant + 8
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("v%02d", i)
		module := "package trstctl.policy\n# " + id + "\n"
		if i == 1 {
			module += "#" + strings.Repeat("a", policyVersionMaxModuleBytes) // a legacy module over today's size limit
		}
		payload, err := json.Marshal(policyVersionAuthoredEvent{ID: id, Kind: "lifecycle", Module: module, ModuleSHA256: id})
		if err != nil {
			t.Fatal(err)
		}
		if err := foldPolicyVersionEvent(state, "tenant-a", events.Event{ID: "ev-" + id, TenantID: "tenant-a", Type: policyVersionAuthoredEventType, Data: payload}); err != nil {
			t.Fatalf("legacy version %d: %v", i, err)
		}
	}
	activated, _ := json.Marshal(policyVersionActivatedEvent{ID: "v00", Kind: "lifecycle", PreviousModule: strings.Repeat("b", policyVersionMaxModuleBytes+1)})
	if err := foldPolicyVersionEvent(state, "tenant-a", events.Event{ID: "ev-act", TenantID: "tenant-a", Type: policyVersionActivatedEventType, Data: activated}); err != nil {
		t.Fatalf("legacy activation: %v", err)
	}
	retainPolicyVersionText(state)
	if len(state.order) != total {
		t.Fatalf("folded version count = %d, want %d", len(state.order), total)
	}
	active := state.items["v00"]
	if active.moduleWithheld || !strings.Contains(active.Module, "# v00") || active.previousModule == "" {
		t.Fatalf("active version lost its text or rollback module: %+v", active)
	}
	kept, bytes := 0, 0
	for _, id := range state.order {
		rec := state.items[id]
		if rec.moduleWithheld {
			if rec.Module != "" || rec.moduleEventID != "ev-"+id {
				t.Fatalf("withheld version %s: module=%q event=%q", id, rec.Module, rec.moduleEventID)
			}
			continue
		}
		if id != "v00" && rec.previousModule != "" {
			t.Fatalf("inactive version %s kept a rollback module", id)
		}
		kept++
		bytes += len(rec.Module)
	}
	if kept > policyVersionMaxPerTenant || bytes > policyVersionMaxPerTenant*policyVersionMaxModuleBytes+len(active.Module) {
		t.Fatalf("retained %d texts, %d bytes", kept, bytes)
	}
	if !state.items["v01"].moduleWithheld || state.items[fmt.Sprintf("v%02d", total-1)].moduleWithheld {
		t.Fatal("the oldest texts should be withheld and the newest kept")
	}
	if err := checkPolicyVersionBudget(state, "package trstctl.policy"); err == nil {
		t.Fatal("a tenant over the version limit authored a new version")
	}
}

func TestPolicyVersionListItemOmitsModuleText(t *testing.T) {
	item := policyVersionListItem(policyVersionResponse{
		ID: "version", Module: "package trstctl.policy", ModuleSHA256: "digest", Active: true,
		previousModule: "package previous", Status: "active",
	})
	if item.ID != "version" || item.ModuleSHA256 != "digest" || item.Module != "" || !item.RollbackAvailable || item.previousModule != "" {
		t.Fatalf("list item retained executable source or lost metadata: %+v", item)
	}
}
