// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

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
