// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// Every path that records a decision asks who decides, before it reads or writes anything.
func TestEveryRecordedDecisionAsksWhoDecides(t *testing.T) {
	refused := errors.New("not a person")
	ctx := authz.WithDecisionBar(context.Background(), func(context.Context, string) error { return refused })
	o := &Orchestrator{}
	for name, decide := range map[string]func() error{
		"approval queue": func() error {
			_, err := o.RecordOperationApprovalDecision(ctx, "t", OperationApprovalDecision{RequestID: "r", IntentDigest: "d", Approver: "a"})
			return err
		},
		"certificate rule": func() error {
			_, err := o.ApproveProfileEdit(ctx, "t", "r", "a")
			return err
		},
		"access request": func() error {
			_, err := o.DecideAccessChangeRequest(ctx, "t", "r", AccessChangeDecisionRequest{})
			return err
		},
		"access review": func() error {
			_, err := o.DecideNHIReviewItem(ctx, "t", "c", "i", NHIReviewDecisionRequest{})
			return err
		},
		"provider access consent": func() error {
			_, err := o.ConsentProviderAccess(ctx, "t", "g", "a", true, "")
			return err
		},
	} {
		if err := decide(); !errors.Is(err, refused) {
			t.Errorf("%s recorded a decision without asking who decides: %v", name, err)
		}
	}
}
