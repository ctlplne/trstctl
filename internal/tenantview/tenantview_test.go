// SPDX-License-Identifier: BUSL-1.1

package tenantview

import (
	"encoding/json"
	"testing"
)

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

func TestEventRefShapeAndReplay(t *testing.T) {
	const tenantA, tenantB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	seen := map[int64]bool{}
	for n := int64(1); n <= 3000; n++ {
		ref := EncodeRef(tenantA, OutboxID, n)
		if !IsRef(ref) || ref >= 1<<53 {
			t.Fatalf("ref(%d) = %d is outside [2^52, 2^53)", n, ref)
		}
		if float64(ref) != float64(ref+0) || int64(float64(ref)) != ref {
			t.Fatalf("ref %d is not exact as a double", ref)
		}
		if seen[ref] {
			t.Fatalf("ref(%d) repeats", n)
		}
		seen[ref] = true
		if back, ok := DecodeRef(tenantA, OutboxID, ref); !ok || back != n {
			t.Fatalf("decode(encode(%d)) = %d %v", n, back, ok)
		}
		// Raw IDs from retained events still decode to themselves.
		if back, ok := DecodeRef(tenantA, OutboxID, n); !ok || back != n {
			t.Fatalf("legacy raw %d decoded to %d %v", n, back, ok)
		}
		if EncodeRef(tenantB, OutboxID, n) == ref {
			t.Fatalf("another tenant sees the same ref for %d", n)
		}
	}
	// Another tenant's activity between two of this tenant's rows moves no visible count.
	if d := EncodeRef(tenantA, OutboxID, 4101) - EncodeRef(tenantA, OutboxID, 100); d == 4001 || d == -4001 {
		t.Fatalf("refs differ by the row distance %d", d)
	}
	for _, bad := range []int64{0, -1, 1 << 53, 1<<53 + 5} {
		if _, ok := DecodeRef(tenantA, OutboxID, bad); ok {
			t.Fatalf("decoded %d", bad)
		}
	}
	if EncodeRef(tenantA, OutboxID, 0) != 0 || EncodeRef(tenantA, OutboxID, -4) != -4 {
		t.Fatal("non-positive ids must pass through for the caller's own validation")
	}
}

func TestSameEventRefsAcrossShapes(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	ref := EncodeRef(tenant, OutboxID, 77)
	oldShape := []byte(`{"id":"r","outbox_id":77,"status":"x"}`)
	newShape := []byte(`{"id":"r","outbox_id":` + itoa(ref) + `,"status":"x"}`)
	if !SameEventRefs(tenant, OutboxID, oldShape, newShape, "outbox_id") {
		t.Fatal("old and new shape of one event differ")
	}
	other := []byte(`{"id":"r","outbox_id":78,"status":"x"}`)
	if SameEventRefs(tenant, OutboxID, other, newShape, "outbox_id") {
		t.Fatal("different rows compared equal")
	}
	changed := []byte(`{"id":"r","outbox_id":` + itoa(ref) + `,"status":"y"}`)
	if SameEventRefs(tenant, OutboxID, oldShape, changed, "outbox_id") {
		t.Fatal("a different status compared equal")
	}
	if SameEventRefs(tenant, OutboxID, oldShape, newShape) {
		t.Fatal("with no named fields the shapes are different bytes")
	}
}

func itoa(v int64) string { return string(formatInt(v)) }

func TestSealedCursorIsOpaqueBoundAndRoundTrips(t *testing.T) {
	const tenantA, tenantB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	if SealCursor(tenantA, "findings", 0) != "" {
		t.Fatal("zero position must stay no cursor")
	}
	first, second := SealCursor(tenantA, "findings", 1000), SealCursor(tenantA, "findings", 1001)
	if first == second || first == "" {
		t.Fatalf("cursors %q %q", first, second)
	}
	if n, ok := OpenCursor(tenantA, "findings", first); !ok || n != 1000 {
		t.Fatalf("open = %d %v", n, ok)
	}
	if _, ok := OpenCursor(tenantB, "findings", first); ok {
		t.Fatal("another tenant's cursor was accepted")
	}
	if _, ok := OpenCursor(tenantA, "activity", first); ok {
		t.Fatal("another endpoint's cursor was accepted")
	}
	if SealCursor(tenantB, "findings", 1000) == first {
		t.Fatal("two tenants see the same cursor")
	}
	for _, bad := range []string{"", "1000", "AAAA", first[:len(first)-2], first + "A"} {
		if _, ok := OpenCursor(tenantA, "findings", bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// C0543: a field of a nested object is compared as the row it stands for, so
// an identity.revoked event written by an older replica (raw containment row)
// is the same event as the one a newer replica would append (reference).
func TestSameEventRefsComparesNestedFieldsAndFailsClosed(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111110543"
	ref := EncodeRef(tenant, OutboxID, 77)
	mk := func(v int64, other string) []byte {
		b, _ := json.Marshal(map[string]any{"to": "revoked", "compromise_containment": map[string]any{"outbox_id": v, "receipt_id": other}})
		return b
	}
	if !SameEventRefs(tenant, OutboxID, mk(77, "r"), mk(ref, "r"), "compromise_containment.outbox_id") {
		t.Fatal("raw and reference shapes of one row differ")
	}
	if SameEventRefs(tenant, OutboxID, mk(77, "r"), mk(ref, "other"), "compromise_containment.outbox_id") {
		t.Fatal("a different receipt compared equal")
	}
	if SameEventRefs(tenant, OutboxID, mk(78, "r"), mk(ref, "r"), "compromise_containment.outbox_id") {
		t.Fatal("a different row compared equal")
	}
	if SameEventRefs(tenant, OutboxID, mk(77, "r"), mk(ref, "r"), "compromise_containment.other") {
		t.Fatal("an unnamed field was normalized")
	}
	if got := EncodeRef(tenant, OutboxID, RefBase); got != 0 {
		t.Fatalf("an ID that cannot be scrambled was returned as %d, want 0", got)
	}
}
