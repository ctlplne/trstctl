// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A browser acknowledgement cannot resurrect the approval. The consumption
// must survive both overlapping execution attempts and a fresh projection.
func TestMCPAuthorizationSurvivesColdRebuild(t *testing.T) {
	s := newStore(t)
	resetOrchestratorOperationApprovals(t, s)
	log := openLog(t)
	proj := projections.New(s)
	ctx := context.Background()
	e, err := log.Append(ctx, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegisteredJSON("mcp-reviewed-operations")})
	if err != nil {
		t.Fatal(err)
	}
	if err := proj.Apply(ctx, e); err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(log, s, nil)
	author := events.ContextWithActor(ctx, events.Actor{Subject: "requester"})
	reviewer := events.ContextWithActor(ctx, events.Actor{Subject: "reviewer"})
	approved := func(target string, ttl time.Duration) (orchestrator.OperationApprovalIntent, store.OperationApprovalRequest) {
		t.Helper()
		intent := orchestrator.OperationApprovalIntent{
			ResourceKind: store.MCPApprovalKind, Action: store.MCPApprovalAction, ResourceID: "mcp:" + target,
			ResourceName: "Delete a disposable owner", Requester: "requester", FromState: "target:" + target, ToState: "request:bound",
			RequiredApprovals: 1, TTL: ttl, Reason: "Exercise independent review", EvidenceRefs: []string{"operation:deleteOwner", "target:" + target},
		}
		row, err := orch.EnsureOperationApprovalRequest(author, tenantA, intent)
		if err != nil {
			t.Fatal(err)
		}
		if err := orch.AuthorizeMCPTool(author, tenantA, intent, row); !errors.Is(err, store.ErrApprovalNotReady) {
			t.Fatalf("pending proposal = %v, want approval not ready", err)
		}
		_, err = orch.RecordOperationApprovalDecision(reviewer, tenantA, orchestrator.OperationApprovalDecision{RequestID: row.ID, IntentDigest: row.IntentDigest, Approver: "reviewer", Decision: store.ApprovalDecisionApprove})
		if err != nil {
			t.Fatal(err)
		}
		row, err = s.GetOperationApproval(ctx, tenantA, row.ID)
		if err != nil || row.Status != store.ApprovalStatusApproved {
			t.Fatalf("approved status %q, %v", row.Status, err)
		}
		return intent, row
	}
	intent, row := approved("first", time.Hour)
	if err := orch.AuthorizeMCPTool(reviewer, tenantA, intent, row); !errors.Is(err, store.ErrApprovalDigestMismatch) {
		t.Fatalf("a reviewer cannot execute the requester's operation, got %v", err)
	}
	start := make(chan struct{})
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { <-start; done <- orch.AuthorizeMCPTool(author, tenantA, intent, row) }()
	}
	close(start)
	wins, spent := 0, 0
	for i := 0; i < 2; i++ {
		switch err := <-done; {
		case err == nil:
			wins++
		case errors.Is(err, store.ErrApprovalConsumed):
			spent++
		default:
			t.Fatalf("authorization returned %v", err)
		}
	}
	if wins != 1 || spent != 1 {
		t.Fatalf("concurrent attempts produced %d grants and %d spent responses", wins, spent)
	}
	consumed, err := s.GetOperationApproval(ctx, tenantA, row.ID)
	if err != nil || consumed.Status != store.ApprovalStatusConsumed || consumed.ConsumedEventID == "" {
		t.Fatalf("consumption missing: status %q, err %v", consumed.Status, err)
	}
	if err := proj.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	restored, err := s.GetOperationApproval(ctx, tenantA, row.ID)
	if err != nil || restored.Status != store.ApprovalStatusConsumed || restored.ConsumedEventID != consumed.ConsumedEventID {
		t.Fatalf("cold replay lost consumption: status %q, err %v", restored.Status, err)
	}
	if err := orch.AuthorizeMCPTool(author, tenantA, intent, row); !errors.Is(err, store.ErrApprovalConsumed) {
		t.Fatalf("spent authorization after rebuild = %v", err)
	}
	expiring, short := approved("short", 3*time.Second)
	time.Sleep(time.Until(short.ExpiresAt.Add(time.Millisecond)))
	if err := orch.AuthorizeMCPTool(author, tenantA, expiring, short); !errors.Is(err, store.ErrApprovalExpired) {
		t.Fatalf("elapsed approval returned %v", err)
	}
}
