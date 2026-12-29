// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"fmt"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Agents of one tenant report at the same moment. Each report is recorded; none is sent back
// because another one is declaring its source.
func TestAgentsReportingTogetherAreAllRecorded(t *testing.T) {
	s, log := newStore(t), openLog(t)
	ctx := t.Context()
	o := orchestrator.NewOrchestrator(log, s, nil)
	if err := o.RegisterTenant(ctx, tenantA, "Fleet customer", "register"); err != nil {
		t.Fatal(err)
	}
	const agents = 4
	id := func(i int) string { return fmt.Sprintf("44444444-4444-4444-8444-4444444444b%d", i) }
	for i := range agents {
		if err := s.UpsertAgent(ctx, store.Agent{ID: id(i), TenantID: tenantA, Name: fmt.Sprintf("host-%d", i), Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	errs := make([]error, agents)
	for i := range agents {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, errs[i] = o.RecordAgentInventory(ctx, tenantA, fmt.Sprintf("host-%d", i), id(i), "ssh",
				[]store.DiscoveryFinding{{Kind: "ssh_key", Ref: "/home/a/.ssh/authorized_keys", Fingerprint: fmt.Sprintf("SHA256:%d", i)}})
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("host-%d: %v", i, err)
		}
	}
}
