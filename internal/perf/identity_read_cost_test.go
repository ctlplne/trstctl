// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A request to issue asks who the identity is several times before it writes. The first
// question brings the answer along for the others, so only the read of what was written,
// for the response, is a round trip of its own.
func TestIssueRequestReadsTheIdentityOnItsOwnOnce(t *testing.T) {
	t.Setenv("TRSTCTL_PERF_SQL_TOP", t.TempDir()+"/statements")
	t.Setenv("TRSTCTL_PERF_SQL_CALLERS", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	stack, err := startLiveEvalStack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	stack.breakdown.startPhase("realistic")
	for range 2 { // the first request of a phase is its warm-up and is not counted
		if err := stack.measuredIssuance(); err != nil {
			t.Fatal(err)
		}
	}
	stack.breakdown.stopPhase()
	alone := 0
	for statement, total := range stack.breakdown.stmts {
		if strings.HasPrefix(statement, "BATCH | begin read only | SELECT id::text, tenant_id::text, kind, name, owner_id::text, issuer_i") &&
			strings.Contains(statement, "executeIdentityTransition") {
			alone += total.n
		}
	}
	if alone != 1 {
		t.Fatalf("the issue request read the identity on its own %d times, want once", alone)
	}
}
