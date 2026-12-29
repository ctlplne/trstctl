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
	if err != nil || withdrawn.Status != store.ApprovalStatusSuperseded || withdrawn.EndedReason != store.EndedReasonWithdrawn {
		t.Fatalf("withdraw = %+v, %v", withdrawn, err)
	}
	again, err := orch.WithdrawOperationApproval(ctx, tenantA, review.ID, "bob")
	if err != nil || again.Status != store.ApprovalStatusSuperseded {
		t.Fatalf("second withdraw = %+v, %v", again, err)
	}
	_, err = orch.RecordOperationApprovalDecision(ctx, tenantA, orchestrator.OperationApprovalDecision{
		RequestID: review.ID, IntentDigest: review.IntentDigest, Approver: "dave", Decision: store.ApprovalDecisionApprove,
	})
	if !errors.Is(err, store.ErrApprovalWithdrawn) || !errors.Is(err, store.ErrApprovalSuperseded) {
		t.Fatalf("approving a withdrawn request = %v, want withdrawn", err)
	}

	mine, err := s.ListPAMRequestsByRequester(ctx, tenantA, "bob", 10, nil, "")
	if err != nil || len(mine) != 1 || mine[0].ID != review.ID || mine[0].Status != store.ApprovalStatusSuperseded {
		t.Fatalf("bob's requests = %+v, %v", mine, err)
	}

	if err := projections.New(s).Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := s.GetOperationApproval(ctx, tenantA, review.ID)
	if err != nil || rebuilt.Status != store.ApprovalStatusSuperseded || rebuilt.EndedReason != store.EndedReasonWithdrawn {
		t.Fatalf("rebuilt request = %+v, %v", rebuilt, err)
	}
}

// An approved request that nobody used blocks the same change under another key.
// The requester gets out by withdrawing it; a denied request cannot be withdrawn.
func TestWithdrawingAnApprovedRequestFreesTheChange(t *testing.T) {
	s := newStore(t)
	resetOrchestratorOperationApprovals(t, s)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "withdraw-granted"}); err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(openLog(t), s, nil)
	const identityID = "77200000-0000-4000-8000-000000000012"
	seedLifecycleIdentity(t, s, tenantA, identityID, orchestrator.StateRequested)
	intent := orchestrator.OperationApprovalIntent{
		ResourceKind: "identity", ResourceID: identityID, ResourceName: "checkout",
		Action: "issue", Requester: "alice", FromState: string(orchestrator.StateRequested),
		ToState: string(orchestrator.StateIssued), RequiredApprovals: 1, TTL: time.Hour,
		EvidenceRefs: []string{"idempotency-key-sha256:first"},
	}
	first, err := orch.EnsureOperationApprovalRequest(ctx, tenantA, intent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orch.RecordOperationApprovalDecision(ctx, tenantA, orchestrator.OperationApprovalDecision{
		RequestID: first.ID, IntentDigest: first.IntentDigest, Approver: "bob", Decision: store.ApprovalDecisionApprove,
	}); err != nil {
		t.Fatal(err)
	}
	second := intent
	second.EvidenceRefs = []string{"idempotency-key-sha256:second"}
	var granted *orchestrator.ApprovalAlreadyGrantedError
	if _, err := orch.EnsureOperationApprovalRequest(ctx, tenantA, second); !errors.As(err, &granted) {
		t.Fatalf("second key before the withdrawal = %v, want approval_already_granted", err)
	}
	if _, err := orch.WithdrawOperationApproval(ctx, tenantA, first.ID, "bob"); !errors.Is(err, store.ErrApprovalRequestNotFound) {
		t.Fatalf("an approver withdrawing = %v, want not found", err)
	}
	if got, err := orch.WithdrawOperationApproval(ctx, tenantA, first.ID, "alice"); err != nil || got.EndedReason != store.EndedReasonWithdrawn {
		t.Fatalf("withdraw = %+v, %v", got, err)
	}
	fresh, err := orch.EnsureOperationApprovalRequest(ctx, tenantA, second)
	if err != nil || fresh.Status != store.ApprovalStatusPending || fresh.ID == first.ID {
		t.Fatalf("second key after the withdrawal = %+v, %v, want a new pending request", fresh, err)
	}

	if _, err := orch.RecordOperationApprovalDecision(ctx, tenantA, orchestrator.OperationApprovalDecision{
		RequestID: fresh.ID, IntentDigest: fresh.IntentDigest, Approver: "bob", Decision: store.ApprovalDecisionDeny, Reason: "no",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := orch.WithdrawOperationApproval(ctx, tenantA, fresh.ID, "alice"); !errors.Is(err, store.ErrApprovalNotWithdrawable) {
		t.Fatalf("withdrawing a denied request = %v, want not withdrawable", err)
	}
}
