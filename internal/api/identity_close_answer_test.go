// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestCloseAnswerIsKeptOnlyWhenNothingIsLeftToRepeat(t *testing.T) {
	failed := identityCloseResponse{Items: []identityCloseItem{{Result: siteClosed}, {Result: siteCloseFailed, Detail: "Repeat the command."}}}
	destinationStays := identityCloseResponse{Items: []identityCloseItem{{Result: siteClosed, Detail: "The destination x could not be removed yet. Repeat the command."}}}
	done := identityCloseResponse{Items: []identityCloseItem{{Result: siteClosed}, {Result: siteAlreadyClosed}, {Result: siteCannotClose}}}
	for name, tc := range map[string]struct {
		resp    identityCloseResponse
		waiting bool
	}{"a failed site": {failed, true}, "a destination that stays": {destinationStays, true}, "every site settled": {done, false}} {
		status, _, err := closeOutcome(tc.resp)
		_, isWaiting := err.(*waitingAnswer)
		if isWaiting != tc.waiting || (!tc.waiting && (status != http.StatusOK || err != nil)) {
			t.Errorf("%s: status %d, error %v, want waiting = %v", name, status, err, tc.waiting)
		}
	}
}

// The same command under the same Idempotency-Key runs again after an answer that holds a failed
// site, and is answered from the record after one that does not.
func TestRepeatedCloseUnderOneKeyRunsAgainOnlyAfterAFailedSite(t *testing.T) {
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil, WithInsecureHeaderResolver())
	runs := 0
	answers := []identityCloseResponse{
		{Items: []identityCloseItem{{Result: siteCloseFailed}}},
		{Items: []identityCloseItem{{Result: siteClosed}}},
	}
	post := func() (identityCloseResponse, int) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/identities/close", strings.NewReader(`{"identity_ids":["a"]}`))
		req = req.WithContext(context.WithValue(req.Context(), principalCtxKey, authz.Principal{TenantID: "11111111-1111-4111-8111-111111111111", Subject: "operator"}))
		req.Header.Set("Idempotency-Key", "close-1")
		rr := httptest.NewRecorder()
		a.mutate(rr, req, "close-1", func(context.Context, string) (int, any, error) {
			runs++
			return closeOutcome(answers[min(runs, len(answers))-1])
		})
		var got identityCloseResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
			t.Fatalf("answer %q: %v", rr.Body.String(), err)
		}
		return got, rr.Code
	}
	if got, code := post(); code != http.StatusOK || got.Items[0].Result != siteCloseFailed {
		t.Fatalf("first answer = %d %+v", code, got)
	}
	if got, code := post(); code != http.StatusOK || got.Items[0].Result != siteClosed || runs != 2 {
		t.Fatalf("repeat = %d %+v after %d runs, want the failed site tried again", code, got, runs)
	}
	if got, code := post(); code != http.StatusOK || got.Items[0].Result != siteClosed || runs != 2 {
		t.Fatalf("second repeat = %d %+v after %d runs, want the recorded answer", code, got, runs)
	}
}
