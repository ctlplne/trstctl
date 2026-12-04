// SPDX-License-Identifier: BUSL-1.1

package operator

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// M0083: a takeover or renewal is a compare-and-swap on the Lease's
// resourceVersion, so a stale view is answered 409 and the replica does not lead.
func TestM0083LeasePatchCarriesTheResourceVersionItRead(t *testing.T) {
	var patched map[string]any
	var conflict bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"metadata":{"name":"l","resourceVersion":"41"},"spec":{"holderIdentity":"old","leaseDurationSeconds":15,"renewTime":"2026-06-25T11:00:00.000000Z"}}`))
		case http.MethodPatch:
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &patched)
			meta, _ := patched["metadata"].(map[string]any)
			if meta["resourceVersion"] != "41" || conflict {
				http.Error(w, "conflict", http.StatusConflict)
				return
			}
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	now := time.Date(2026, 6, 25, 12, 0, 0, 0, time.UTC)
	e := NewLeaseElector(NewClient(srv.URL, "fake-sa-token", srv.Client()), "ns", "l", "new", 15*time.Second, func() time.Time { return now })
	ok, err := e.TryAcquireOrRenew(context.Background())
	if err != nil || !ok {
		t.Fatalf("takeover of an expired lease = %v, %v", ok, err)
	}
	meta, _ := patched["metadata"].(map[string]any)
	if meta["resourceVersion"] != "41" {
		t.Fatalf("patch metadata = %v, want the resourceVersion read with the decision", patched["metadata"])
	}
	conflict = true
	if ok, err := e.TryAcquireOrRenew(context.Background()); err != nil || ok {
		t.Fatalf("a 409 must leave the replica a follower, got %v, %v", ok, err)
	}
}
