// SPDX-License-Identifier: BUSL-1.1

package azurekv_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/azurekv"
)

// TestN0138RollbackBoundsEmptyVersionPages pins that a vault that answers
// every version page empty with a fresh nextLink ends the rollback after a
// bounded number of pages.
func TestN0138RollbackBoundsEmptyVersionPages(t *testing.T) {
	var calls atomic.Int64
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n > 5000 {
			http.Error(w, "runaway", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"value":[],"nextLink":%q}`, fmt.Sprintf("%s/certificates/%s/versions?api-version=7.4&page=%d", srv.URL, certName, n))
	}))
	defer srv.Close()
	c := azurekv.New(srv.URL, azurekv.StaticToken([]byte(token)))
	ops := connector.NewHTTPOps(srv.Client())
	_, err := connector.RunRollback(context.Background(), c, ops, connector.Rollback{Target: certName, PredecessorFingerprint: "aa"})
	if err == nil {
		t.Fatal("rollback succeeded against an empty vault")
	}
	if got := calls.Load(); got > 40 {
		t.Fatalf("rollback made %d page requests; want a bounded count", got)
	}
}
