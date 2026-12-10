// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"fmt"
	"testing"
)

func TestGraphInventoryUsesEachVerifiedBackendsOwnCut(t *testing.T) {
	version := func(origin string, lower, upper int64) *GraphInventoryVersion {
		return &GraphInventoryVersion{tenant: "one", origin: origin, lower: lower, upper: upper, schema: []byte("catalog"),
			relations: []graphRelationVersion{{oid: 10, file: 20, members: []byte("aaaa01"), allBefore: true}}}
	}
	a, b := version("first", 10, 12), version("second", 100, 102)
	yes := func() bool { return true }
	both := b.WithEquivalentListing(a, yes)
	if !both.matches(version("first", 12, 20)) || !both.matches(version("second", 102, 104)) {
		t.Fatal("an independently verified backend lost its original horizon")
	}
	for _, unsafe := range []*GraphInventoryVersion{
		version("first", 11, 20), version("second", 90, 103),
		version("replacement backend", 110, 112), version("first", 12, 10+1<<31),
	} {
		if both.matches(unsafe) {
			t.Fatalf("accepted backend %q at [%d,%d)", unsafe.origin, unsafe.lower, unsafe.upper)
		}
	}
	different := b.WithEquivalentListing(a, func() bool { return false })
	if different.matches(version("first", 110, 112)) || b.matches(version("first", 110, 112)) {
		t.Fatal("an unequal listing or its unmodified input inherited another backend")
	}
	for _, change := range []func(*GraphInventoryVersion){
		func(v *GraphInventoryVersion) { v.tenant = "other" },
		func(v *GraphInventoryVersion) { v.store = &Store{} },
		func(v *GraphInventoryVersion) { v.schema = []byte("new catalog") },
		func(v *GraphInventoryVersion) { v.relations[0].file++ },
		func(v *GraphInventoryVersion) { v.relations[0].oid++ },
		func(v *GraphInventoryVersion) { v.relations[0].members = []byte("aaaa02") },
	} {
		foreign := version("third", 102, 105)
		change(foreign)
		if foreign.WithEquivalentListing(both, func() bool { t.Fatal("compared contents across different inventory evidence"); return true }) != foreign {
			t.Fatal("combined different inventory versions")
		}
	}
	young := version("first", 12, 20)
	young.relations[0].allBefore = false
	if both.matches(young) {
		t.Fatal("retained backend ignored a changed row")
	}
	for i := range 20 {
		both = version(fmt.Sprint(i), 110, 112).WithEquivalentListing(both, yes)
	}
	if both.matches(version("first", 120, 121)) || !both.matches(version("18", 120, 121)) || len(both.otherBackends) != 7 {
		t.Fatal("the bounded backend history did not retain the most recent cuts")
	}
}

func TestGraphInventoryMatchesPhysicalScanRotation(t *testing.T) {
	// tidsend encodes a fixed six-byte (block, slot) tuple for each row.
	const membership = "aaaa01aaaa02bbbb01cccc01"
	version := func(members string, allBefore bool) *GraphInventoryVersion {
		return &GraphInventoryVersion{tenant: "one", origin: "session", lower: 100, upper: 100,
			relations: []graphRelationVersion{{oid: 10, file: 20, members: []byte(members), allBefore: allBefore}}}
	}
	previous := version(membership, true)
	for _, tc := range []struct {
		name        string
		rows        string
		older, want bool
	}{
		{"identical", membership, true, true},
		{"starts at a later block", "bbbb01cccc01aaaa01aaaa02", true, true},
		{"starts at the last tuple", "cccc01aaaa01aaaa02bbbb01", true, true},
		{"missing tuple", "bbbb01cccc01aaaa01", true, false},
		{"same count with a replacement", "bbbb01cccc02aaaa01aaaa02", true, false},
		{"same count with a repeated tuple", "bbbb01cccc01aaaa01aaaa01", true, false},
		{"sequence cut inside a tuple", membership[1:] + membership[:1], true, false},
		{"rotated tuple locations with a newer writer", "bbbb01cccc01aaaa01aaaa02", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := previous.matches(version(tc.rows, tc.older)); got != tc.want {
				t.Fatalf("cache reuse = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGraphMembershipOutlivesDriverRow(t *testing.T) {
	const rows = "aaaa01aaaa02bbbb01cccc01"
	var initial *GraphInventoryVersion
	driver := []byte(rows)
	owned := initial.retainGraphMembers(0, driver)
	if &owned[0] == &driver[0] {
		t.Fatal("first inventory retained the driver's row")
	}
	v := &GraphInventoryVersion{relations: []graphRelationVersion{{members: owned}}}
	for _, cut := range []int{0, 6, 18} {
		copy(driver, rows[cut:]+rows[:cut])
		got := v.retainGraphMembers(0, driver)
		if &got[0] != &owned[0] {
			t.Fatalf("rotation at byte %d allocated another membership", cut)
		}
	}
	copy(driver, "aaaa01aaaa02bbbb02cccc01")
	replacement := v.retainGraphMembers(0, driver)
	other := v.retainGraphMembers(1, driver)
	clear(driver)
	if string(owned) != rows || string(replacement) != "aaaa01aaaa02bbbb02cccc01" || !bytes.Equal(other, replacement) {
		t.Fatal("advancing the driver corrupted an inventory version")
	}
}
