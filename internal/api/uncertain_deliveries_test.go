// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/uncertain"
)

// The release of an uncertain delivery is administrator-only and a durable
// mutation (so the Idempotency-Key is required); the listing is read-only.
func TestUncertainDeliveryRoutesAreAdministratorOnlyAndTheReleaseIsIdempotent(t *testing.T) {
	a := New(nil, nil, nil)
	seen := map[string]bool{}
	for _, r := range a.routes() {
		switch r.opID {
		case "listUncertainDeliveries":
			seen[r.opID] = true
			if r.method != http.MethodGet || r.perm != authz.Wildcard || r.mutation {
				t.Errorf("%s: method=%s perm=%q mutation=%v", r.opID, r.method, r.perm, r.mutation)
			}
		case "releaseUncertainDelivery":
			seen[r.opID] = true
			if r.method != http.MethodPost || r.perm != authz.Wildcard || !r.mutation {
				t.Errorf("%s: method=%s perm=%q mutation=%v", r.opID, r.method, r.perm, r.mutation)
			}
		}
	}
	if len(seen) != 2 {
		t.Fatalf("routes found: %v, want both", seen)
	}
}

// Without an orchestrator the routes answer 501 rather than panic, and a
// refusal maps to the status an operator can act on.
func TestUncertainReleaseRefusalsMapToActionableStatuses(t *testing.T) {
	a := New(nil, nil, nil)
	if _, err := a.uncertainService(); err == nil {
		t.Fatal("a deployment without an orchestrator must refuse")
	}
	cases := []struct {
		err  error
		want int
	}{
		{uncertain.ErrNotFound, http.StatusNotFound},
		{orchestrator.ErrUncertainDeliveryLive, http.StatusConflict},
		{orchestrator.ErrUncertainDeliveryChanged, http.StatusConflict},
		{orchestrator.ErrUncertainDeliveryNotAcknowledged, http.StatusUnprocessableEntity},
		{store.ErrApprovalNotReady, http.StatusConflict},
	}
	for _, c := range cases {
		var se interface{ StatusCode() int }
		got := uncertainReleaseAPIError(c.err)
		if got == nil || errors.Is(got, nil) {
			t.Fatalf("%v: no error", c.err)
		}
		if errors.As(got, &se) && se.StatusCode() != c.want {
			t.Errorf("%v: status %d, want %d", c.err, se.StatusCode(), c.want)
		}
	}
}
