// SPDX-License-Identifier: BUSL-1.1

package tenantview

import "testing"

func TestMaskHidesCountAndOrderAndComesBack(t *testing.T) {
	const tenantA, tenantB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	if Mask(tenantA, StreamPosition, 0) != 0 {
		t.Fatal("zero must stay zero")
	}
	previous := uint64(0)
	for n := uint64(1); n <= 2000; n++ {
		masked := Mask(tenantA, StreamPosition, n)
		if masked == 0 || masked == n {
			t.Fatalf("mask(%d) = %d", n, masked)
		}
		if back, ok := Unmask(tenantA, StreamPosition, masked); !ok || back != n {
			t.Fatalf("unmask(mask(%d)) = %d %v", n, back, ok)
		}
		if masked == previous+1 {
			t.Fatalf("consecutive numbers stayed consecutive at %d", n)
		}
		previous = masked
		if Mask(tenantB, StreamPosition, n) == masked || Mask(tenantA, OutboxID, n) == masked {
			t.Fatalf("another tenant or kind sees the same value for %d", n)
		}
	}
	if id := MaskID(tenantA, OutboxID, 42); id <= 0 {
		t.Fatalf("masked id = %d", id)
	} else if back, ok := UnmaskID(tenantA, OutboxID, id); !ok || back != 42 {
		t.Fatalf("unmask id = %d %v", back, ok)
	}
	if MaskID(tenantA, OutboxID, -1) != 0 {
		t.Fatal("a negative id was masked to a value")
	}
	if _, ok := UnmaskID(tenantA, OutboxID, -5); ok {
		t.Fatal("a negative masked id was accepted")
	}
	// A value masked for one tenant does not name the same row for another.
	if back, ok := Unmask(tenantB, StreamPosition, Mask(tenantA, StreamPosition, 7)); ok && back == 7 {
		t.Fatal("one tenant's masked value opened as the same number for another")
	}
}
