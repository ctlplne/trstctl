// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A requester takes back a request nobody used: only they can, no reviewer can
// approve it afterwards, and a rebuild from the event log reads the same.
func TestRequesterWithdrawsAnUnusedApprovalRequest(t *testing.T) {
	s := newStore(t)
	resetOrchestratorOperationApprovals(t, s)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "withdraw-review"}); err != nil {
		t.Fatal(err)
	}
	log := openLog(t)
	orch := orchestrator.NewOrchestrator(log, s, nil)
	intent := orchestrator.OperationApprovalIntent{
		ResourceKind: "pam", ResourceID: "pam:withdraw-proof", ResourceName: "ssh/web-1:user", Action: "activate",
		Requester: "bob", FromState: "attested", ToState: "active", Reason: "INC-9",
		EvidenceRefs: []string{"pam-attestor:browser_session"}, RequiredApprovals: 1, TTL: time.Hour,
	}
	review, err := orch.EnsureOperationApprovalRequest(ctx, tenantA, intent)
	if err != nil {
		t.Fatal(err)
	}
	other := intent
	other.Requester = "carol"
	other.ResourceID = "pam:other-proof"
	if _, err := orch.EnsureOperationApprovalRequest(ctx, tenantA, other); err != nil {
		t.Fatal(err)
	}

	if _, err := orch.WithdrawOperationApproval(ctx, tenantA, review.ID, "carol"); !errors.Is(err, store.ErrApprovalRequestNotFound) {
		t.Fatalf("another person withdrawing = %v, want not found", err)
	}
	withdrawn, err := orch.WithdrawOperationApproval(ctx, tenantA, review.ID, "bob")
	if err != nil || withdrawn.Status != store.ApprovalStatusSuperseded {
		t.Fatalf("withdraw = %+v, %v", withdrawn, err)
	}
	again, err := orch.WithdrawOperationApproval(ctx, tenantA, review.ID, "bob")
	if err != nil || again.Status != store.ApprovalStatusSuperseded {
		t.Fatalf("second withdraw = %+v, %v", again, err)
	}
	_, err = orch.RecordOperationApprovalDecision(ctx, tenantA, orchestrator.OperationApprovalDecision{
		RequestID: review.ID, IntentDigest: review.IntentDigest, Approver: "dave", Decision: store.ApprovalDecisionApprove,
	})
	if !errors.Is(err, store.ErrApprovalSuperseded) {
		t.Fatalf("approving a withdrawn request = %v, want superseded", err)
	}

	mine, err := s.ListPAMRequestsByRequester(ctx, tenantA, "bob", 10, nil, "")
	if err != nil || len(mine) != 1 || mine[0].ID != review.ID || mine[0].Status != store.ApprovalStatusSuperseded {
		t.Fatalf("bob's requests = %+v, %v", mine, err)
	}

	if err := projections.New(s).Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := s.GetOperationApproval(ctx, tenantA, review.ID)
	if err != nil || rebuilt.Status != store.ApprovalStatusSuperseded {
		t.Fatalf("rebuilt request = %+v, %v", rebuilt, err)
	}
}
