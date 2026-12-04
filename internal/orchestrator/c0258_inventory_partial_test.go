// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// C0258: an oversized or repeated finding is refused and counted on its own;
// the other findings in the same agent report are still recorded.
func TestC0258RecordAgentInventoryKeepsGoodFindings(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	const agentID = "44444444-4444-4444-8444-44444444c258"
	if err := s.UpsertAgent(ctx, store.Agent{ID: agentID, TenantID: tenantA, Name: "c0258-agent", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(log, s, nil)
	run, recorded, rejected, err := orch.RecordAgentInventory(ctx, tenantA, "c0258-agent", agentID, "filesystem", []store.DiscoveryFinding{
		{Kind: "api_key", Ref: "good-one", Fingerprint: "fp-1"},
		{Kind: "api_key", Ref: strings.Repeat("r", 1025), Fingerprint: "fp-big"},
		{Kind: "api_key", Ref: "good-one", Fingerprint: "fp-1"},
		{Kind: "api_key", Ref: "good-two", Fingerprint: "fp-2"},
	})
	if err != nil {
		t.Fatalf("mixed batch refused as a whole: %v", err)
	}
	if recorded != 2 || rejected != 2 || run.Status != "partial" {
		t.Fatalf("recorded=%d rejected=%d status=%q, want 2, 2, partial", recorded, rejected, run.Status)
	}
}

// C0258: a report in which every named finding is refused has nothing to
// record, so it is refused whole before any event.
func TestC0258RecordAgentInventoryRefusesAnAllInvalidBatch(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	const agentID = "44444444-4444-4444-8444-44444444c259"
	if err := s.UpsertAgent(ctx, store.Agent{ID: agentID, TenantID: tenantA, Name: "c0258-bad-agent", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(log, s, nil)
	if _, _, _, err := orch.RecordAgentInventory(ctx, tenantA, "c0258-bad-agent", agentID, "filesystem", []store.DiscoveryFinding{
		{Kind: "api_key", Ref: strings.Repeat("r", 1025), Fingerprint: "fp-big"},
	}); !errors.Is(err, orchestrator.ErrDiscoveryFindingInvalid) {
		t.Fatalf("all-invalid batch err = %v, want ErrDiscoveryFindingInvalid", err)
	}
}
