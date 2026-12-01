// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"trstctl.com/trstctl/internal/eventstest"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
)

// TestHeavyReadRoutesUseSeparatePool checks that history and computed reads
// use the bounded query pool while ordinary API reads retain their own capacity.
func TestHeavyReadRoutesUseSeparatePool(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()

	st := newServerTestStore(t)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open event log: %v", err)
	}

	// The query pool has one occupied worker and no queue; the API pool is free.
	set := bulkhead.NewSet(
		bulkhead.Config{Name: bulkhead.SubsystemAPI, Workers: 4, Queue: 64},
		bulkhead.Config{Name: bulkhead.SubsystemQuery, Workers: 1, Queue: 0},
	)
	srv, err := Build(ctx, Deps{Store: st, Log: log, Bulkhead: set})
	if err != nil {
		_ = log.Close()
		st.Close()
		t.Fatalf("build control plane: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// Occupy the query worker for the duration of the route checks.
	release := make(chan struct{})
	defer close(release)
	occupied := make(chan struct{})
	for {
		if err := set.Pool(bulkhead.SubsystemQuery).Submit(func() { close(occupied); <-release }); err == nil {
			break
		}
	}
	<-occupied

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	status := func(path string) int {
		req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	// History and computed reads shed on the query pool.
	for _, p := range []string{
		"/api/v1/graph", "/api/v1/risk/credentials",
		"/api/v1/audit/events", "/api/v1/audit/export",
		"/api/v1/reports/evidence/controls", "/api/v1/mdm/intune/devices/device-1/trace",
	} {
		if got := status(p); got != http.StatusServiceUnavailable {
			t.Errorf("GET %s = %d, want 503 (heavy read must shed on the dedicated query pool)", p, got)
		}
	}

	// An ordinary API read reaches its route without query-pool admission.
	if got := status("/api/v1/owners"); got == http.StatusServiceUnavailable {
		t.Errorf("GET /api/v1/owners = 503; CRUD must NOT be starved by the saturated query pool (SPINE-005)")
	}
}
