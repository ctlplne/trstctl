// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestMCPApprovalsAlwaysRequireIndependentReview(t *testing.T) {
	r := store.OperationApprovalRequest{ResourceKind: store.MCPApprovalKind, Action: store.MCPApprovalAction, Requester: "applicant", IntentDigest: "digest"}
	for _, sole := range []bool{false, true} {
		decision := OperationApprovalDecision{Approver: r.Requester, IntentDigest: r.IntentDigest, Decision: store.ApprovalDecisionApprove, SoleOperator: sole}
		if !errors.Is(validateOperationApprovalDecisionTarget(r, decision), store.ErrApprovalSelfDecision) {
			t.Errorf("applicant was admitted as the reviewer, sole=%t", sole)
		}
	}
	if err := validateOperationApprovalDecisionTarget(r, OperationApprovalDecision{Approver: "reviewer", IntentDigest: r.IntentDigest, Decision: store.ApprovalDecisionApprove}); err != nil {
		t.Fatal(err)
	}
}
