// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
)

// C0484: a whitespace-padded outcome must be refused, not treated as terminal.
func TestC0484PaddedJobOutcomeRefused(t *testing.T) {
	a := &agentService{}
	for _, outcome := range []string{"verified ", " verified", "verify_failed\n", "\texecuted"} {
		_, err := a.ReportJobResult(context.Background(), &transport.ReportJobResultRequest{JobID: 1, Outcome: outcome})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("outcome %q: got %v, want InvalidArgument", outcome, err)
		}
	}
}
