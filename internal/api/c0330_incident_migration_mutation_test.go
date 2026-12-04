// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/migration"
)

// TestC0330GenericMigrationRoutesRefuseIncidentRuns proves the keys:write
// migration routes cannot drive a run an incident owns.
func TestC0330GenericMigrationRoutesRefuseIncidentRuns(t *testing.T) {
	err := refuseIncidentMigrationMutation(migration.Run{Incident: &migration.IncidentPlan{}})
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusConflict {
		t.Fatalf("err = %v, want 409", err)
	}
	if err := refuseIncidentMigrationMutation(migration.Run{}); err != nil {
		t.Fatalf("an ordinary run was refused: %v", err)
	}
}
