// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"errors"
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/succession"
)

// An attached family's decoder refuses a known type at a schema version it does
// not know (agent delegation, succession). During replay or the live tail that
// is a deterministic tenant-scoped rejection: the tenant is confined, like an
// unknown core schema, and every other tenant keeps projecting. Key-custody and
// lifecycle events, a legacy global scope and an unsequenced event still stop.
func TestC0543UnknownFamilySchemaConfinesTheTenant(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	_, delegationErr := delegation.Decode(events.Event{Type: delegation.TypeRevocationDirective,
		SchemaVersion: delegation.RevocationDirectiveSchemaV1 + 40, Data: []byte(`{}`)})
	_, successionErr := succession.Decode(events.Event{Type: succession.TypeKEMRewrapRequested,
		SchemaVersion: succession.KEMRewrapRequestedSchemaV1 + 40, Data: []byte(`{}`)})
	for name, err := range map[string]error{"delegation": delegationErr, "succession": successionErr} {
		if !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
			t.Fatalf("%s decoder error = %v, want ErrUnknownSchemaVersion", name, err)
		}
		wrapped := fmt.Errorf("projections: apply extension %s seq 9: %w", name, err)
		ordinary := events.Event{Type: "nhi.kem.rewrap.requested", TenantID: tenant, Sequence: 9}
		if !tenantConfinedApplyFailure(ordinary, wrapped) {
			t.Errorf("%s: an unknown family schema is not confined to its tenant", name)
		}
		if tenantConfinedApplyFailure(events.Event{Type: ordinary.Type, TenantID: tenant}, wrapped) {
			t.Errorf("%s: an unsequenced event was confined", name)
		}
		if tenantConfinedApplyFailure(events.Event{Type: ordinary.Type, TenantID: "not-a-tenant", Sequence: 9}, wrapped) {
			t.Errorf("%s: an event with no customer tenant was confined", name)
		}
	}
	if tenantConfinedApplyFailure(events.Event{Type: EventTenantOffboarded, TenantID: tenant, Sequence: 9},
		fmt.Errorf("%w", delegationErr)) {
		t.Error("a key-state mutation with an unknown schema was confined instead of stopping replay")
	}
}

// The converted event types of the attached families follow the same strict
// shape rule as the core ones: at or above the reference version the field must
// be the tenant's reference, below it a raw position, and neither shape
// resolves under the other's version. They are not in knownSchemaVersions: the
// family decoder is what refuses a version this build does not know.
func TestC0543FamilyStreamFieldShapeFollowsSchemaVersion(t *testing.T) {
	const tenant, other, seq = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", uint64(98765)
	if len(familyStreamRefVersions) == 0 {
		t.Fatal("no attached-family event type is converted")
	}
	for _, f := range familyStreamRefVersions {
		if _, gated := knownSchemaVersions[f.EventType]; gated {
			t.Errorf("%s is a core event type; list it with the core stream-position versions", f.EventType)
		}
		if got, ok := StreamRefVersionOf(f.EventType); !ok || got != f.Version {
			t.Errorf("%s: StreamRefVersionOf = (%d, %v), want %d", f.EventType, got, ok, f.Version)
		}
		ref := EventSequenceRef(tenant, seq)
		if got, ok := SequenceAt(tenant, f.EventType, f.Version, ref); !ok || got != seq {
			t.Errorf("%s v%d: reference = (%d, %v), want (%d, true)", f.EventType, f.Version, got, ok, seq)
		}
		if _, ok := SequenceAt(tenant, f.EventType, f.Version, seq); ok {
			t.Errorf("%s v%d: a raw sequence was accepted under the reference version", f.EventType, f.Version)
		}
		if got, ok := SequenceAt(tenant, f.EventType, f.Base, seq); !ok || got != seq {
			t.Errorf("%s v%d: raw sequence = (%d, %v), want (%d, true)", f.EventType, f.Base, got, ok, seq)
		}
		if _, ok := SequenceAt(tenant, f.EventType, f.Base, ref); ok {
			t.Errorf("%s v%d: a reference was accepted under the old version", f.EventType, f.Base)
		}
		if back, ok := SequenceAt(other, f.EventType, f.Version, ref); ok && back == seq {
			t.Errorf("%s v%d: another tenant resolves the reference to the same position", f.EventType, f.Version)
		}
	}
}

// Two tenants' references to the same positions neither show the positions nor
// their order or distance, for every attached-family event type.
func TestC0543FamilyStreamReferencesRevealNeitherOrderNorDistance(t *testing.T) {
	const a, b = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	pairs := orderProbePairs()
	for _, f := range familyStreamRefVersions {
		inversions := 0
		for _, p := range pairs {
			lo, hi := p[0], p[1]
			for _, tenant := range []string{a, b} {
				rl, rh := EventSequenceRef(tenant, lo), EventSequenceRef(tenant, hi)
				if rl == lo || rh == hi || rl == 0 || rh == 0 {
					t.Fatalf("%s %s: raw or empty references for %d and %d", f.EventType, tenant, lo, hi)
				}
				if d := int64(rh) - int64(rl); d == int64(hi-lo) || d == -int64(hi-lo) { // #nosec G115 -- test values are small positive sequence numbers chosen by the test (CWE-190)
					t.Fatalf("%s %s: the distance between %d and %d shows through", f.EventType, tenant, lo, hi)
				}
				if rh < rl {
					inversions++
				}
				if back, ok := SequenceAt(tenant, f.EventType, f.Version, rl); !ok || back != lo {
					t.Fatalf("%s %s: reference does not lead back to %d (%d, %v)", f.EventType, tenant, lo, back, ok)
				}
			}
			if EventSequenceRef(a, lo) == EventSequenceRef(b, lo) {
				t.Fatalf("%s: two tenants share a reference for position %d", f.EventType, lo)
			}
		}
		if inversions == 0 {
			t.Fatalf("%s: every reference pair keeps the order of the positions", f.EventType)
		}
	}
}

// orderProbePairs returns enough position pairs that an order-preserving
// mapping cannot pass by chance. The mask key is random per test process, so
// each pair keeps its order with probability one half; four pairs let about
// one run in 250 see no inversion at all.
func orderProbePairs() [][2]uint64 {
	pairs := [][2]uint64{{10, 11}, {10, 5_000_010}, {100, 101}, {7, 4_000_000}}
	for i := uint64(0); i < 60; i++ {
		pairs = append(pairs, [2]uint64{20 + i, 1_000 + 37*i})
	}
	return pairs
}
