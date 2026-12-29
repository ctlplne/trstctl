// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"slices"
	"testing"
)

func TestStateTableListOfAnOlderDatabase(t *testing.T) {
	older := slices.DeleteFunc(postgresStateTables(), func(table string) bool {
		_, later := stateTablesAddedIn[table]
		return later
	})
	if len(older)+len(stateTablesAddedIn) != len(postgresStateTables()) {
		t.Fatalf("a table of stateTablesAddedIn is not classified: %v", stateTablesAddedIn)
	}
	for _, version := range stateTablesAddedIn {
		if version <= LastPlainStreamSchema {
			t.Fatalf("migration %d is not later than 0.7.5", version)
		}
	}
	if err := validatePostgresStateTables(older); err != nil {
		t.Fatalf("the tables of 0.7.5: %v", err)
	}
	if err := validatePostgresStateTables(older[1:]); err == nil {
		t.Fatalf("a set without %s was accepted", older[0])
	}
}

func TestDatabaseSchemaArtifactRoundTrip(t *testing.T) {
	m := NewFullManifest([]Artifact{DatabaseSchemaArtifact(624)})
	if m.DatabaseSchema() != 624 || NewFullManifest(nil).DatabaseSchema() != 0 {
		t.Fatalf("schema %d", m.DatabaseSchema())
	}
}
