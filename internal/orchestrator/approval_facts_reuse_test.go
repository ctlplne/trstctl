// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Asking again with other facts answers the open request, with the facts it was made with.
func TestAskingAgainKeepsTheOpenRequestAndItsFacts(t *testing.T) {
	s := newStore(t)
	resetOrchestratorOperationApprovals(t, s)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "facts"}); err != nil {
		t.Fatal(err)
	}
	log := openLog(t)
	orch := orchestrator.NewOrchestrator(log, s, nil)
	intent := orchestrator.OperationApprovalIntent{ResourceKind: "code_signing", ResourceID: "code-signing/api", ResourceName: "API",
		Action: "rotate", Requester: "alice", FromState: "active", ToState: "rotated", TargetVersion: 1, Reason: "rotation",
		EvidenceRefs: []string{"evidence:a"}, Facts: []string{"asks:key: first"}, RequiredApprovals: 2, TTL: time.Hour}
	first, err := orch.EnsureOperationApprovalRequest(ctx, tenantA, intent)
	if err != nil {
		t.Fatal(err)
	}
	head, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	intent.Facts = []string{"asks:key: second"}
	again, err := orch.EnsureOperationApprovalRequest(ctx, tenantA, intent)
	if err != nil {
		t.Fatal(err)
	}
	after, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID || again.IntentDigest != first.IntentDigest || after != head || !slices.Equal(again.Facts, []string{"asks:key: first"}) {
		t.Fatalf("asked again = %+v (events %d to %d), want the open request unchanged", again, head, after)
	}
}
