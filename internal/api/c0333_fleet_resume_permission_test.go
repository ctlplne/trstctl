// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// TestC0333LegacyFleetResumeNeedsCertsIssueAndAResumableStatus proves the
// resume gate no longer depends on the run being migration-backed.
func TestC0333LegacyFleetResumeNeedsCertsIssueAndAResumableStatus(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	writer := context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "s",
		Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: []authz.Permission{authz.IncidentsWrite}}, Scope: authz.Scope{TenantID: tenant}}}})
	if err := requireMigrationIssuePermission(writer, tenant); err == nil {
		t.Fatal("incidents:write alone passed the issue gate")
	}
	for _, status := range []string{"running", "executed", "rolled_back", "rollback_recorded"} {
		err := requireFleetRunResumable(store.IncidentFleetReissuanceRun{Status: status})
		if ae, ok := err.(*apiError); !ok || ae.status != http.StatusConflict {
			t.Errorf("status %q: err = %v, want 409", status, err)
		}
	}
	if err := requireFleetRunResumable(store.IncidentFleetReissuanceRun{Status: "paused"}); err != nil {
		t.Errorf("a paused legacy run was refused: %v", err)
	}
}
