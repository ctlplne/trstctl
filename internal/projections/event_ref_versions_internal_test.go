// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

// previousKnownVersions is the SCHEMA-001 table of a binary from before C0543:
// the current table without the versions that name an outbox row by reference.
func previousKnownVersions() map[string]map[int]bool {
	old := make(map[string]map[int]bool, len(knownSchemaVersions))
	for typ, versions := range knownSchemaVersions {
		c := make(map[int]bool, len(versions))
		for v := range versions {
			c[v] = true
		}
		old[typ] = c
	}
	for _, f := range outboxRefVersions {
		delete(old[f.EventType], f.Version)
	}
	return old
}

// previousKnownVersionsBeforeStreamRefs is the SCHEMA-001 table of the binary
// just before the stream-position references: the current table without the
// versions that name a stream position by reference (outbox references stay).
func previousKnownVersionsBeforeStreamRefs() map[string]map[int]bool {
	old := make(map[string]map[int]bool, len(knownSchemaVersions))
	for typ, versions := range knownSchemaVersions {
		c := make(map[int]bool, len(versions))
		for v := range versions {
			c[v] = true
		}
		old[typ] = c
	}
	for _, f := range streamRefVersions {
		delete(old[f.EventType], f.Version)
	}
	return old
}

// N-1: a binary that does not know a family's reference version must refuse
// the event with the schema-version error, never read the reference as a raw
// row ID and write a receipt unlinked from its row.
func TestC0543PreviousBinaryRejectsEveryReferenceVersion(t *testing.T) {
	old := previousKnownVersions()
	if len(outboxRefVersions) != 26 {
		t.Fatalf("converted versions = %d, want the 11 families plus their split versions and the host-agent receipts: Windows local account SSH trust endpoint recovery service dependent scan and step Windows local rotation and certificate custody and the renewal failure alert (26)", len(outboxRefVersions))
	}
	for _, f := range outboxRefVersions {
		e := events.Event{Type: f.EventType, SchemaVersion: f.Version, Sequence: 7}
		if err := validateSchemaVersionAgainst(old, e); !errors.Is(err, ErrUnknownSchemaVersion) {
			t.Errorf("%s v%d: previous table error = %v, want ErrUnknownSchemaVersion", f.EventType, f.Version, err)
		}
		if err := ValidateSchemaVersion(e); err != nil {
			t.Errorf("%s v%d: current table rejects its own version: %v", f.EventType, f.Version, err)
		}
		// The raw-counter version the previous binary writes is still known to both.
		prev := events.Event{Type: f.EventType, SchemaVersion: f.Base, Sequence: 7}
		if err := validateSchemaVersionAgainst(old, prev); err != nil {
			t.Errorf("%s v%d: previous table rejects its own version: %v", f.EventType, f.Base, err)
		}
		if err := ValidateSchemaVersion(prev); err != nil {
			t.Errorf("%s v%d: retained event no longer validates: %v", f.EventType, f.Base, err)
		}
	}
}

// The shape follows the version, in both directions: a reference under an old
// version and a raw counter under the new one are both refused.
func TestC0543OutboxFieldShapeFollowsSchemaVersion(t *testing.T) {
	const tenant, row = "tenant-a", int64(321)
	for _, f := range outboxRefVersions {
		ref := EventOutboxRef(tenant, row)
		if got, ok := OutboxRowAt(tenant, f.EventType, f.Version, ref); !ok || got != row {
			t.Errorf("%s v%d: reference = (%d, %v), want (%d, true)", f.EventType, f.Version, got, ok, row)
		}
		if _, ok := OutboxRowAt(tenant, f.EventType, f.Version, row); ok {
			t.Errorf("%s v%d: a raw counter was accepted under the reference version", f.EventType, f.Version)
		}
		if got, ok := OutboxRowAt(tenant, f.EventType, f.Base, row); !ok || got != row {
			t.Errorf("%s v%d: raw counter = (%d, %v), want (%d, true)", f.EventType, f.Base, got, ok, row)
		}
		if _, ok := OutboxRowAt(tenant, f.EventType, f.Base, ref); ok {
			t.Errorf("%s v%d: a reference was accepted under the old version", f.EventType, f.Base)
		}
	}
}
