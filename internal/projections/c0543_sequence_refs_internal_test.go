// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"encoding/json"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenantview"
)

// N-1: a binary that does not know a stream-position family's reference
// version refuses the event with the schema-version error instead of reading a
// reference as a position. The raw version stays known to both.
func TestC0543PreviousBinaryRejectsEveryStreamReferenceVersion(t *testing.T) {
	old := previousKnownVersionsBeforeStreamRefs()
	if len(streamRefVersions) != 6 {
		t.Fatalf("stream-position versions = %d, want the 6 converted event types", len(streamRefVersions))
	}
	for _, f := range streamRefVersions {
		e := events.Event{Type: f.EventType, SchemaVersion: f.Version, Sequence: 7}
		if err := validateSchemaVersionAgainst(old, e); !errors.Is(err, ErrUnknownSchemaVersion) {
			t.Errorf("%s v%d: previous table error = %v, want ErrUnknownSchemaVersion", f.EventType, f.Version, err)
		}
		if err := ValidateSchemaVersion(e); err != nil {
			t.Errorf("%s v%d: current table rejects its own version: %v", f.EventType, f.Version, err)
		}
		prev := events.Event{Type: f.EventType, SchemaVersion: f.Base, Sequence: 7}
		if err := validateSchemaVersionAgainst(old, prev); err != nil {
			t.Errorf("%s v%d: previous table rejects its own version: %v", f.EventType, f.Base, err)
		}
		if err := ValidateSchemaVersion(prev); err != nil {
			t.Errorf("%s v%d: retained event no longer validates: %v", f.EventType, f.Base, err)
		}
	}
}

// The shape follows the version in both directions.
func TestC0543StreamFieldShapeFollowsSchemaVersion(t *testing.T) {
	const tenant, seq = "tenant-a", uint64(98765)
	for _, f := range streamRefVersions {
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
		if _, ok := SequenceAt("tenant-b", f.EventType, f.Version, ref); ok {
			if other, _ := SequenceAt("tenant-b", f.EventType, f.Version, ref); other == seq {
				t.Errorf("%s v%d: another tenant resolves the reference to the same position", f.EventType, f.Version)
			}
		}
	}
}

// Two tenants' references to the same positions neither show the positions nor
// their order or distance.
func TestC0543StreamReferencesRevealNeitherOrderNorDistance(t *testing.T) {
	const a, b = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	pairs := [][2]uint64{{10, 11}, {10, 5_000_010}, {100, 101}, {7, 4_000_000}}
	inversions, same := 0, 0
	for _, p := range pairs {
		lo, hi := p[0], p[1]
		for _, tenant := range []string{a, b} {
			rl, rh := EventSequenceRef(tenant, lo), EventSequenceRef(tenant, hi)
			if rl == lo || rh == hi || rl == 0 || rh == 0 {
				t.Fatalf("%s: raw or empty references for %d and %d", tenant, lo, hi)
			}
			if d := int64(rh) - int64(rl); d == int64(hi-lo) || d == -int64(hi-lo) { // #nosec G115 -- test values are small positive sequence numbers chosen by the test (CWE-190)
				t.Fatalf("%s: the distance between %d and %d shows through", tenant, lo, hi)
			}
			if rh < rl {
				inversions++
			}
			if back, ok := SequenceAt(tenant, EventProjectionTenantQuarantineResolved, ProjectionTenantQuarantineResolvedRefSchemaVersion, rl); !ok || back != lo {
				t.Fatalf("%s: reference does not lead back to %d (%d, %v)", tenant, lo, back, ok)
			}
		}
		if EventSequenceRef(a, lo) == EventSequenceRef(b, lo) {
			same++
		}
	}
	if same != 0 {
		t.Fatalf("two tenants share a reference for one position %d times", same)
	}
	if inversions == 0 {
		t.Fatalf("every reference pair keeps the order of the positions: the order shows through")
	}
}

// C0543: the quarantine resolution names the failed event by the tenant's
// reference; the retained raw (version 1) form still resolves; and neither
// shape resolves under the other's version.
func TestC0543QuarantineResolutionNamesTheFailedEventByReference(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const failed = uint64(424242)
	e, err := NewProjectionTenantQuarantineResolved(tenant, failed, "unknown_core_schema", "CASE-1")
	if err != nil {
		t.Fatal(err)
	}
	if e.SchemaVersion != ProjectionTenantQuarantineResolvedRefSchemaVersion {
		t.Fatalf("schema version = %d, want %d", e.SchemaVersion, ProjectionTenantQuarantineResolvedRefSchemaVersion)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(e.Data, &wire); err != nil {
		t.Fatal(err)
	}
	var shown uint64
	if err := json.Unmarshal(wire["failed_sequence"], &shown); err != nil || shown == failed || !tenantview.IsRef(int64(shown)) {
		t.Fatalf("failed_sequence on the wire = %d (%v), want a reference that is not the raw sequence", shown, err)
	}
	got, err := DecodeProjectionTenantQuarantineResolved(e)
	if err != nil || got.FailedSequence != failed {
		t.Fatalf("decoded = %+v, %v; want failed sequence %d", got, err, failed)
	}
	// A retained version-1 event carries the raw sequence.
	legacy, _ := json.Marshal(ProjectionTenantQuarantineResolved{FailedRef: failed, ReasonCode: "unknown_core_schema",
		Disposition: QuarantineDispositionSkipEvent})
	old := events.Event{Type: EventProjectionTenantQuarantineResolved, TenantID: tenant, SchemaVersion: 1, Data: legacy}
	if got, err := DecodeProjectionTenantQuarantineResolved(old); err != nil || got.FailedSequence != failed {
		t.Fatalf("legacy decode = %+v, %v; want failed sequence %d", got, err, failed)
	}
	// Wrong shape for the version is refused both ways.
	old.SchemaVersion = ProjectionTenantQuarantineResolvedRefSchemaVersion
	if _, err := DecodeProjectionTenantQuarantineResolved(old); err == nil {
		t.Fatal("a raw sequence was accepted under the reference version")
	}
	e.SchemaVersion = 1
	if _, err := DecodeProjectionTenantQuarantineResolved(e); err == nil {
		t.Fatal("a reference was accepted under the raw version")
	}
	// Another tenant cannot use the reference to name a different event.
	e.SchemaVersion = ProjectionTenantQuarantineResolvedRefSchemaVersion
	e.TenantID = "22222222-2222-4222-8222-222222222222"
	if got, err := DecodeProjectionTenantQuarantineResolved(e); err == nil && got.FailedSequence == failed {
		t.Fatal("another tenant resolves the reference to the same failed event")
	}
}

// C0543: secret.rotation_schedule.ran names the registration and configuration
// events by reference from version 4; each shape is accepted only under its own
// version, and another tenant cannot resolve the references.
func TestC0543RotationScheduleRanShapeFollowsSchemaVersion(t *testing.T) {
	const tenant, other = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	const registration, config = uint64(4242), uint64(98765)
	raw := SecretRotationScheduleRan{TenantRegistrationRef: registration, ConfigRef: config}
	ref := SecretRotationScheduleRan{
		TenantRegistrationRef: EventSequenceRef(tenant, registration), ConfigRef: EventSequenceRef(tenant, config),
	}
	for _, c := range []struct {
		name    string
		version int
		pl      SecretRotationScheduleRan
		ok      bool
	}{
		{"raw under v3", SecretRotationScheduleRanEventSchemaVersion, raw, true},
		{"raw under v2", 2, SecretRotationScheduleRan{ConfigRef: config}, true},
		{"reference under v4", SecretRotationScheduleRanRefSchemaVersion, ref, true},
		{"raw under v4", SecretRotationScheduleRanRefSchemaVersion, raw, false},
		{"reference under v3", SecretRotationScheduleRanEventSchemaVersion, ref, false},
		{"one raw field under v4", SecretRotationScheduleRanRefSchemaVersion,
			SecretRotationScheduleRan{TenantRegistrationRef: ref.TenantRegistrationRef, ConfigRef: config}, false},
	} {
		gotRegistration, gotConfig, ok := c.pl.Resolve(tenant, c.version)
		if ok != c.ok {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.ok)
		}
		if ok && c.pl.TenantRegistrationRef != 0 && (gotRegistration != registration || gotConfig != config) {
			t.Errorf("%s: resolved (%d, %d), want (%d, %d)", c.name, gotRegistration, gotConfig, registration, config)
		}
	}
	if gotRegistration, _, ok := ref.Resolve(other, SecretRotationScheduleRanRefSchemaVersion); ok && gotRegistration == registration {
		t.Error("another tenant resolves the reference to the same registration")
	}
	if v, ok := StreamRefVersionOf(EventSecretRotationScheduleRan); !ok || v != SecretRotationScheduleRanRefSchemaVersion {
		t.Errorf("stream reference version of the event = (%d, %v)", v, ok)
	}
}
