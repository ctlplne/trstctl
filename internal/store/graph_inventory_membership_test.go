// SPDX-License-Identifier: BUSL-1.1

package store

import "testing"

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
