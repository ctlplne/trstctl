// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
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

func TestPolicyVersionReplayKeepsRetainedStateBounded(t *testing.T) {
	state := &policyVersionState{items: map[string]*policyVersionResponse{}, activeByKind: map[string]string{}}
	for i := 0; i < policyVersionMaxPerTenant; i++ {
		id := strings.Repeat("v", i+1)
		payload, err := json.Marshal(policyVersionAuthoredEvent{ID: id, Kind: "lifecycle", Module: "package trstctl.policy", ModuleSHA256: id})
		if err != nil {
			t.Fatal(err)
		}
		if err := foldPolicyVersionEvent(state, "tenant-a", events.Event{TenantID: "tenant-a", Type: policyVersionAuthoredEventType, Data: payload}); err != nil {
			t.Fatalf("retained version %d: %v", i, err)
		}
	}
	tooMany, _ := json.Marshal(policyVersionAuthoredEvent{ID: "extra", Kind: "lifecycle", Module: "package trstctl.policy", ModuleSHA256: "extra"})
	if err := foldPolicyVersionEvent(state, "tenant-a", events.Event{TenantID: "tenant-a", Type: policyVersionAuthoredEventType, Data: tooMany}); err == nil {
		t.Fatal("retained history exceeded the version limit")
	}
	if len(state.order) != policyVersionMaxPerTenant {
		t.Fatalf("retained version count = %d", len(state.order))
	}
	tooLarge, _ := json.Marshal(policyVersionAuthoredEvent{ID: state.order[0], Kind: "lifecycle", Module: strings.Repeat("a", policyVersionMaxModuleBytes+1), ModuleSHA256: "new"})
	if err := foldPolicyVersionEvent(state, "tenant-a", events.Event{TenantID: "tenant-a", Type: policyVersionAuthoredEventType, Data: tooLarge}); err == nil {
		t.Fatal("retained module exceeded the size limit")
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
