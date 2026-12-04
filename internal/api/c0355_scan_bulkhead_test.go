// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestC0355ScanBulkheadCapsConcurrency proves served scans are bounded per
// tenant and globally, and a release frees its slot exactly once.
func TestC0355ScanBulkheadCapsConcurrency(t *testing.T) {
	g := &secretScanGate{perTenant: map[string]int{}}
	var releases []func()
	for i := 0; i < secretScanMaxPerTenant; i++ {
		rel, ok := g.acquire("a")
		if !ok {
			t.Fatalf("slot %d refused", i)
		}
		releases = append(releases, rel)
	}
	if _, ok := g.acquire("a"); ok {
		t.Fatal("per-tenant cap not enforced")
	}
	releases[0]()
	releases[0]() // a second release must not free another slot
	if _, ok := g.acquire("a"); !ok {
		t.Fatal("released slot not reusable")
	}
	if _, ok := g.acquire("a"); ok {
		t.Fatal("double release freed an extra slot")
	}
	g2 := &secretScanGate{perTenant: map[string]int{}}
	for i := 0; i < secretScanMaxGlobal; i++ {
		if _, ok := g2.acquire(string(rune('a' + i))); !ok {
			t.Fatalf("global slot %d refused", i)
		}
	}
	if _, ok := g2.acquire("z"); ok {
		t.Fatal("global cap not enforced")
	}
}

// TestC0355ScanRefusalSendsRetryAfter proves the bulkhead's 429 carries a
// Retry-After header, not only a body field.
func TestC0355ScanRefusalSendsRetryAfter(t *testing.T) {
	a := New(nil, nil, nil)
	rec := httptest.NewRecorder()
	a.writeError(rec, &apiError{status: http.StatusTooManyRequests, detail: "busy", ext: map[string]any{"retry_after_seconds": 5}})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("status %d Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}
