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

// The reach list holds approved privileged-session requests only, with the
// people who approved each, inside the period asked for.
func TestListPAMReachReturnsApprovedRequestsWithTheirApprovers(t *testing.T) {
	s := newStore(t)
	resetOrchestratorOperationApprovals(t, s)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "reach-approvals"}); err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(openLog(t), s, nil)
	intent := func(id, requester, name string) orchestrator.OperationApprovalIntent {
		return orchestrator.OperationApprovalIntent{
			ResourceKind: "pam", ResourceID: "pam:" + id, ResourceName: name, Action: "activate",
			Requester: requester, FromState: "attested", ToState: "active", Reason: "INC-9",
			EvidenceRefs: []string{"pam-attestor:browser_session"}, RequiredApprovals: 1, TTL: time.Hour,
		}
	}
	// Bob asked twice for the same account: the newest approval stands for both.
	var approved store.OperationApprovalRequest
	for _, id := range []string{"reach-earlier", "reach-approved"} {
		var err error
		if approved, err = orch.EnsureOperationApprovalRequest(ctx, tenantA, intent(id, "bob", "ssh/web-1:user")); err != nil {
			t.Fatal(err)
		}
		if _, err := orch.RecordOperationApprovalDecision(ctx, tenantA, orchestrator.OperationApprovalDecision{
			RequestID: approved.ID, IntentDigest: approved.IntentDigest, Approver: "mira", Decision: store.ApprovalDecisionApprove,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := orch.EnsureOperationApprovalRequest(ctx, tenantA, intent("reach-waiting", "carol", "ssh/web-2:user")); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	rows, err := s.ListPAMReach(ctx, tenantA, now.Add(-time.Hour), now.Add(time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != approved.ID || rows[0].Person != "bob" || rows[0].ResourceName != "ssh/web-1:user" ||
		!slices.Equal(rows[0].Approvers, []string{"mira"}) || rows[0].SoleOperator || rows[0].Opened || rows[0].Checkout || rows[0].Emergency {
		t.Fatalf("rows = %+v", rows)
	}
	earlier, err := s.ListPAMReach(ctx, tenantA, now.Add(-48*time.Hour), now.Add(-24*time.Hour), 100)
	if err != nil || len(earlier) != 0 {
		t.Fatalf("a period before the request = %+v, %v", earlier, err)
	}
}
