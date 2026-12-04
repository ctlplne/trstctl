// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/policy"
)

type c0052Engine struct{ err error }

func (e c0052Engine) Evaluate(context.Context, policy.Input) (policy.Decision, error) {
	return policy.Decision{}, e.err
}

// C0052: licensed workers reach the served policy engine through the server,
// and get an error (never an allow) before the gate is assembled.
func TestC0052ServedLifecyclePolicyFailsClosedUntilAssembled(t *testing.T) {
	s := &Server{}
	p := servedLifecyclePolicy{s}
	if _, err := p.Evaluate(context.Background(), policy.Input{}); err == nil {
		t.Fatal("an unassembled gate evaluated without an error")
	}
	want := errors.New("from the served engine")
	s.protocolGate.Policy = c0052Engine{want}
	if _, err := p.Evaluate(context.Background(), policy.Input{}); !errors.Is(err, want) {
		t.Fatalf("evaluation did not reach the served engine: %v", err)
	}
}
