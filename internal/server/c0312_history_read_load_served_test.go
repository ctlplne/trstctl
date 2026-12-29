// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

// C0312, C0327, C0335: under load from one tenant with a large retained
// history, the history-replaying reads (audit search and export, evidence
// reports) stay fair. Tenant A floods them with its auditor token; at most two
// of A's run at once and the rest are refused with 429 and Retry-After, never
// left queued on the shared query pool, and tenant B's own audit search still
// answers with only B's events while A's replays run. A read that finds the
// event index still catching up after the burst is told to retry (503 with
// Retry-After), never answered with a server error.
func TestServedHistoryReadsStayFairUnderOneTenantsLargeHistoryLoadC0312(t *testing.T) {
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, nil, func(*Deps) {})
	registerServedTenant(t, h, "History load A")
	tenantB := uuid.NewString()
	registerServedTenantID(t, h, tenantB, "History load B")
	tokA := seedScopedTokenSubject(t, h.store, h.tenant, "auditor-a", "audit:read")
	tokB := seedScopedTokenSubject(t, h.store, tenantB, "auditor-b", "audit:read")

	const historyA = 3000
	const historyB = 5
	seed := func(tenantID string, n int) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := w; i < n; i += 8 {
					data, _ := json.Marshal(map[string]any{"n": i, "note": fmt.Sprintf("history load %d", i)})
					if _, err := h.log.Append(context.Background(), events.Event{ID: uuid.NewString(), Type: "test.audit.recorded", TenantID: tenantID, Data: data}); err != nil {
						errs <- err
						return
					}
				}
			}(w)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("seed %s history: %v", tenantID, err)
		}
	}
	seed(h.tenant, historyA)
	seed(tenantB, historyB)

	// A read right after the burst finds the tenant index behind the new
	// history. It is told to retry, not handed a server error; each retry
	// advances the index until the read answers.
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?limit=10", tokA, nil)
	if status != http.StatusServiceUnavailable || !strings.Contains(string(body), "history_index_catching_up") {
		t.Fatalf("history read while the index catches up = %d %s, want a retryable 503", status, body)
	}
	for attempt := 0; ; attempt++ {
		status, body = secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?limit=10", tokA, nil)
		if status == http.StatusOK {
			break
		}
		if status != http.StatusServiceUnavailable || attempt > 20 {
			t.Fatalf("history read retry %d = %d %s", attempt, status, body)
		}
	}

	routes := []string{
		"/api/v1/audit/events?limit=1000",
		"/api/v1/audit/export?format=ndjson&limit=1000",
		"/api/v1/reports/evidence/access_evidence",
	}
	type result struct {
		route      string
		status     int
		retryAfter string
		body       string
	}
	results := make(chan result, 24)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(route string) {
			defer wg.Done()
			<-start
			req, err := http.NewRequest(http.MethodGet, h.ts.URL+route, nil) // #nosec G704 -- fixed routes of the test's own server (CWE-918)
			if err != nil {
				t.Error(err)
				return
			}
			req.Header.Set("Authorization", "Bearer "+tokA)
			resp, err := h.ts.Client().Do(req) // #nosec G704 -- fixed routes of the test's own server (CWE-918)
			if err != nil {
				t.Error(err)
				return
			}
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
			results <- result{route: route, status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After"), body: string(raw)}
		}(routes[i%len(routes)])
	}
	close(start)

	// Tenant B's read while A's replays are in flight.
	began := time.Now()
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?limit=100", tokB, nil)
	bLatency := time.Since(began)
	var bView struct {
		Events []struct {
			TenantID string `json:"tenant_id"`
		} `json:"events"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &bView) != nil {
		t.Fatalf("tenant B audit search under A's load = %d %s", status, body)
	}
	for _, e := range bView.Events {
		if e.TenantID != "" && e.TenantID != tenantB {
			t.Fatalf("tenant B's search returned tenant %s's event", e.TenantID)
		}
	}

	wg.Wait()
	close(results)
	ok, refused := 0, 0
	for r := range results {
		switch r.status {
		case http.StatusOK:
			ok++
		case http.StatusTooManyRequests:
			refused++
			if r.retryAfter == "" {
				t.Fatal("a refused history read gave no Retry-After")
			}
		default:
			t.Fatalf("tenant A history read %s = %d %s; want 200 or 429, never a saturated pool", r.route, r.status, r.body)
		}
	}
	if ok == 0 || refused == 0 {
		t.Fatalf("tenant A reads: %d answered, %d refused; want both under a concurrent flood", ok, refused)
	}
	t.Logf("tenant A: %d answered, %d refused; tenant B answered in %s", ok, refused, bLatency)
}
