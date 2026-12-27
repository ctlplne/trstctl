// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"
)

// A new PUT or PATCH route must say how two people who edit the same record learn of each
// other: an entry in editables, or in unrevisedWrites with the reason it needs none.
func TestEveryEditRouteComparesRevisions(t *testing.T) {
	a := &API{}
	routes := a.routes()
	byID := map[string]route{}
	for _, r := range routes {
		byID[r.opID] = r
	}
	spec := buildSpec(routes, nil)
	for _, r := range routes {
		if r.method != http.MethodPut && r.method != http.MethodPatch {
			continue
		}
		_, compared := editables[r.opID]
		reason := unrevisedWrites[r.opID]
		if compared == (reason != "") {
			t.Errorf("%s %s (%s): list it in exactly one of editables and unrevisedWrites", r.method, r.path, r.opID)
		}
	}
	for opID, record := range editables {
		write, read := byID[opID], byID[record.read]
		if write.method != http.MethodPut && write.method != http.MethodPatch {
			t.Errorf("editables[%s] is no PUT or PATCH route", opID)
			continue
		}
		if read.method != http.MethodGet {
			t.Errorf("editables[%s] reads through %q, which is no GET route", opID, record.read)
		}
		schema := spec.Components.Schemas[record.schema]
		if schema == nil || len(schema.revisedFields) == 0 {
			t.Errorf("editables[%s]: schema %s covers no field", opID, record.schema)
			continue
		}
		if !answersCarryRevisions(read.resSchema, spec.Components.Schemas) {
			t.Errorf("editables[%s]: the answer of %s holds no %s", opID, record.read, record.schema)
		}
		for field := range record.match {
			if schema.Properties[field] == nil {
				t.Errorf("editables[%s]: %s has no field %s", opID, record.schema, field)
			}
		}
		for _, field := range record.fields {
			if schema.Properties[field] == nil {
				t.Errorf("editables[%s]: %s has no field %s", opID, record.schema, field)
			}
		}
	}
	for opID := range unrevisedWrites {
		if _, ok := byID[opID]; !ok {
			t.Errorf("unrevisedWrites[%s] names no route", opID)
		}
	}
}

func TestEditRevisionIgnoresEmptyFieldsAndOtherFields(t *testing.T) {
	fields := []string{"name", "tags"}
	first, err := editRevision(map[string]any{"name": "a", "tags": []any{}, "seen_at": "1"}, fields)
	if err != nil {
		t.Fatal(err)
	}
	same, err := editRevision(map[string]any{"name": "a", "seen_at": "2"}, fields)
	if err != nil || same != first {
		t.Fatalf("revision changed without an edit: %q %q %v", first, same, err)
	}
	changed, err := editRevision(map[string]any{"name": "b"}, fields)
	if err != nil || changed == first {
		t.Fatalf("revision kept after an edit: %q %q %v", first, changed, err)
	}
}
