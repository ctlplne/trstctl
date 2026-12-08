// SPDX-License-Identifier: BUSL-1.1

package audit_test

import (
	"testing"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543: an archived event names its boundary by the tenant's keyed
// reference (version 3); the raw stream sequence (version 2) stays readable.
// The shape follows the version in both directions.
func TestArchivedEventBoundaryShapeFollowsSchemaVersionC0543(t *testing.T) {
	const tenant, other = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	const seq = uint64(31337)
	ref := audit.ArchivedBoundaryRef(tenant, seq)
	if ref == 0 || ref == seq || !tenantview.IsRef(int64(ref)) { // #nosec G115 -- a reference is below 2^53 (CWE-190)
		t.Fatalf("reference %d for %d is empty, raw, or not a reference", ref, seq)
	}
	if got, ok := (audit.ArchivedEvent{BoundaryRef: ref}).Boundary(tenant, audit.ArchivedEventRefSchemaVersion); !ok || got != seq {
		t.Fatalf("v3 reference = (%d, %v), want (%d, true)", got, ok, seq)
	}
	if got, ok := (audit.ArchivedEvent{BoundaryRef: seq}).Boundary(tenant, audit.ArchivedEventSchemaVersion); !ok || got != seq {
		t.Fatalf("v2 raw = (%d, %v), want (%d, true)", got, ok, seq)
	}
	if _, ok := (audit.ArchivedEvent{BoundaryRef: seq}).Boundary(tenant, audit.ArchivedEventRefSchemaVersion); ok {
		t.Fatal("a raw sequence was accepted under the reference version")
	}
	if _, ok := (audit.ArchivedEvent{BoundaryRef: ref}).Boundary(tenant, audit.ArchivedEventSchemaVersion); ok {
		t.Fatal("a reference was accepted under the raw version")
	}
	if _, ok := (audit.ArchivedEvent{BoundaryRef: ref}).Boundary(tenant, 1); ok {
		t.Fatal("an unknown version resolved a boundary")
	}
	if got, ok := (audit.ArchivedEvent{BoundaryRef: ref}).Boundary(other, audit.ArchivedEventRefSchemaVersion); ok && got == seq {
		t.Fatal("another tenant resolves the reference to the same boundary")
	}
}

// Two tenants' references to nearby boundaries show neither the boundaries nor
// their order or distance; the server compares resolved sequences.
func TestArchivedEventBoundaryReferencesCarryNoOrderC0543(t *testing.T) {
	const a, b = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	inversions := 0
	for _, pair := range orderProbePairs() {
		lo, hi := pair[0], pair[1]
		for _, tenant := range []string{a, b} {
			rl, rh := audit.ArchivedBoundaryRef(tenant, lo), audit.ArchivedBoundaryRef(tenant, hi)
			if rl == 0 || rh == 0 || rl == lo || rh == hi {
				t.Fatalf("%s: raw or empty references for %d and %d", tenant, lo, hi)
			}
			if d := int64(rh) - int64(rl); d == int64(hi-lo) || d == -int64(hi-lo) { // #nosec G115 -- references are below 2^53 (CWE-190)
				t.Fatalf("%s: the distance between %d and %d shows through", tenant, lo, hi)
			}
			if rh < rl {
				inversions++
			}
			for _, seq := range pair {
				ref := audit.ArchivedBoundaryRef(tenant, seq)
				if back, ok := (audit.ArchivedEvent{BoundaryRef: ref}).Boundary(tenant, audit.ArchivedEventRefSchemaVersion); !ok || back != seq {
					t.Fatalf("%s: reference does not lead back to %d", tenant, seq)
				}
			}
		}
		if audit.ArchivedBoundaryRef(a, lo) == audit.ArchivedBoundaryRef(b, lo) {
			t.Fatalf("two tenants share a reference for position %d", lo)
		}
	}
	if inversions == 0 {
		t.Fatal("every reference pair keeps the order of the positions: the order shows through")
	}
}

// orderProbePairs returns enough position pairs that an order-preserving
// mapping cannot pass by chance: the mask key is random per test process, so
// each pair keeps its order with probability one half.
func orderProbePairs() [][2]uint64 {
	pairs := [][2]uint64{{10, 11}, {10, 5_000_010}, {100, 101}, {7, 4_000_000}, {50, 51}, {900, 901}}
	for i := uint64(0); i < 60; i++ {
		pairs = append(pairs, [2]uint64{20 + i, 1_000 + 37*i})
	}
	return pairs
}
