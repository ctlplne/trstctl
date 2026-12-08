// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/eventspec"
)

// previousNewestVersions is the table of the release that first refused a newer
// version of a known type and did not yet know the directive's reference
// version: the current table with the directive at version 1.
func previousNewestVersions() map[string]int {
	previous := make(map[string]int, len(newestVersion))
	for typ, v := range newestVersion {
		previous[typ] = v
	}
	previous[TypeRevocationDirective] = RevocationDirectiveSchemaV1
	return previous
}

// N-1 (C0543): a replica of the previous release refuses a directive that names
// its watermark by reference instead of skipping it. A skipped revocation
// directive is a revocation that never happens; a refused one stops the reader.
func TestPreviousReleaseRefusesTheDirectiveReferenceVersion(t *testing.T) {
	previous := previousNewestVersions()
	data := []byte(`{"tenant_id":"t","subject_id":"s","reason":"compromise","watermark":4503599627370497}`)
	v2 := eventspec.Event{Type: TypeRevocationDirective, SchemaVersion: RevocationDirectiveSchemaV2, Data: data}
	if p, err := decode(v2, previous); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) || p != nil {
		t.Fatalf("previous release decoded the reference version: (%v, %v)", p, err)
	}
	if _, err := Decode(v2); err != nil {
		t.Fatalf("this release does not decode its own version: %v", err)
	}
	v1 := eventspec.Event{Type: TypeRevocationDirective, SchemaVersion: RevocationDirectiveSchemaV1, Data: data}
	if _, err := decode(v1, previous); err != nil {
		t.Fatalf("previous release refuses its own version: %v", err)
	}
	// Nothing else changed between the two tables.
	for typ, v := range newestVersion {
		if typ != TypeRevocationDirective && previous[typ] != v {
			t.Errorf("%s: previous %d, current %d; only the directive moved", typ, previous[typ], v)
		}
	}
	// The same rule holds for every known type at the version after its newest.
	for typ, v := range previous {
		if _, err := decode(eventspec.Event{Type: typ, SchemaVersion: v + 1, Data: []byte(`{}`)}, previous); !errors.Is(err, eventspec.ErrUnknownSchemaVersion) {
			t.Errorf("%s v%d: previous release error = %v", typ, v+1, err)
		}
	}
}
