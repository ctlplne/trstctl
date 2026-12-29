// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// What an assistant asks for is decided by a second person, or, in single-operator mode, by
// the only operator in the browser where they are signed in. The token that the assistant
// uses may be theirs, so a decision made with a token is not enough.
func TestWhoMayDecideWhatAnAssistantAsksFor(t *testing.T) {
	r := store.OperationApprovalRequest{ResourceKind: store.MCPApprovalKind, Action: store.MCPApprovalAction, Requester: "assistant", IntentDigest: "digest"}
	for _, tc := range []struct {
		name               string
		own, sole, browser bool
		want               error
	}{
		{"a second person", false, false, false, nil},
		{"the requester", true, false, true, store.ErrApprovalSelfDecision},
		{"the only operator, with a token", true, true, false, store.ErrApprovalNeedsSignedInPerson},
		{"the only operator, signed in", true, true, true, nil},
		{"the mark on another person's request", false, true, true, store.ErrApprovalSoleOperatorNotRequester},
	} {
		err := validateOperationApprovalDecisionTarget(r, OperationApprovalDecision{
			Approver: "alice", IntentDigest: r.IntentDigest, Decision: store.ApprovalDecisionApprove, SoleOperator: tc.sole, SignedIn: tc.browser,
		}, tc.own)
		if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}
