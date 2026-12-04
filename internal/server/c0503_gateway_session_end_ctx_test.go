// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"
)

// C0503: the seal a gateway's session-end report starts runs on a context
// that outlives the agent's RPC, and is still bounded.
func TestC0503GatewaySessionEndSurvivesRPCCancel(t *testing.T) {
	var ran, hasDeadline bool
	var ctxErr error
	a := &agentService{recordGatewaySessionEnded: func(ctx context.Context, _ string, _ []byte, _ string, _ int) error {
		ran, ctxErr = true, ctx.Err()
		_, hasDeadline = ctx.Deadline()
		return nil
	}}
	rpc, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.endGatewaySession(rpc, "t", nil, "", 1); err != nil {
		t.Fatal(err)
	}
	if !ran || ctxErr != nil {
		t.Fatalf("seal ran=%v ctx error=%v; want a context that ignores the RPC's cancellation", ran, ctxErr)
	}
	if !hasDeadline {
		t.Fatal("seal context has no deadline")
	}
}
