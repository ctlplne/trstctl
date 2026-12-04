// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation"
)

// C0284: after an issuance is recorded, every directive naming the agent gets its
// late-descendant pass; a failure surfaces so the outbox retries.
func TestC0284IssuanceChasesDirectivesNamingTheAgent(t *testing.T) {
	var asked []string
	var chased []string
	w := &issuanceWorker{
		directiveIDs: func(_ context.Context, _ string, subjects []string) ([]string, error) {
			asked = subjects
			return []string{"d1", "d2"}, nil
		},
		followOn: func(_ context.Context, _, id string) error { chased = append(chased, id); return nil },
	}
	if err := w.chaseLateRevocation(context.Background(), "t", "agent-1", delegation.PreconditionsBody{}); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "agent-1" || len(chased) != 2 {
		t.Fatalf("asked=%v chased=%v", asked, chased)
	}
	w.followOn = func(context.Context, string, string) error { return errors.New("transient") }
	if err := w.chaseLateRevocation(context.Background(), "t", "agent-1", delegation.PreconditionsBody{}); err == nil {
		t.Fatal("a failed follow-on was swallowed")
	}
	if err := (&issuanceWorker{}).chaseLateRevocation(context.Background(), "t", "a", delegation.PreconditionsBody{}); err != nil {
		t.Fatalf("unwired worker: %v", err)
	}
}
