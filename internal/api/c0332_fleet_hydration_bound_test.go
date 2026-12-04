// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestC0332FleetRunReadsAreBoundedPerTenant proves one tenant cannot hold more
// than its share of concurrent run reads and that a slot is returned.
func TestC0332FleetRunReadsAreBoundedPerTenant(t *testing.T) {
	var in tenantInflight
	var releases []func()
	for i := 0; i < fleetHydrationPerTenantAt; i++ {
		release, ok := in.acquire("tenant-a")
		if !ok {
			t.Fatalf("slot %d refused", i)
		}
		releases = append(releases, release)
	}
	if _, ok := in.acquire("tenant-a"); ok {
		t.Fatal("a tenant exceeded its concurrent reads")
	}
	if _, ok := in.acquire("tenant-b"); !ok {
		t.Fatal("another tenant was starved")
	}
	releases[0]()
	releases[0]() // idempotent
	if _, ok := in.acquire("tenant-a"); !ok {
		t.Fatal("a released slot was not returned")
	}
	if _, ok := in.acquire("tenant-a"); ok {
		t.Fatal("a double release returned two slots")
	}
}
