// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

// N0116: a mutation whose response is larger than the record limit answers its
// caller in full, keeps only a small marker for replay, and never runs twice.
func TestN0116OversizedMutationResultIsNotRecorded(t *testing.T) {
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
	request := func() *http.Request {
		return mutationBindingRequestWithBody("operator-a", http.MethodPost, "/test/mutations/bulk", `{"n":1}`)
	}
	big := strings.Repeat("r", maxRecordedMutationResultBytes+1)
	calls := 0
	fn := func(context.Context, string) (int, any, error) {
		calls++
		return http.StatusOK, map[string]string{"rows": big}, nil
	}
	first := httptest.NewRecorder()
	a.mutate(first, request(), "bulk-1", fn)
	if first.Code != http.StatusOK || first.Body.Len() <= maxRecordedMutationResultBytes || calls != 1 {
		t.Fatalf("first call = %d with %d bytes after %d runs, want the full 200 response once", first.Code, first.Body.Len(), calls)
	}
	replay := httptest.NewRecorder()
	a.mutate(replay, request(), "bulk-1", fn)
	if replay.Code != http.StatusConflict || calls != 1 || replay.Body.Len() > 1024 {
		t.Fatalf("replay = %d with %d bytes after %d runs, want a small 409 and no second run", replay.Code, replay.Body.Len(), calls)
	}
	if !strings.Contains(replay.Body.String(), "already completed") {
		t.Fatalf("replay body does not say the mutation completed: %s", replay.Body.String())
	}

	// A response at the limit is recorded and replayed as before.
	small := httptest.NewRecorder()
	a.mutate(small, request(), "bulk-2", func(context.Context, string) (int, any, error) {
		return http.StatusCreated, map[string]string{"id": "x"}, nil
	})
	again := httptest.NewRecorder()
	a.mutate(again, request(), "bulk-2", func(context.Context, string) (int, any, error) {
		t.Fatal("a recorded mutation ran again")
		return 0, nil, nil
	})
	if small.Code != http.StatusCreated || again.Code != http.StatusCreated || again.Body.String() != small.Body.String() {
		t.Fatalf("ordinary replay = %d %q, want the recorded 201 %q", again.Code, again.Body.String(), small.Body.String())
	}
}
