// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestN0026StatusIntakeScheduleNeedsIssueAuthority proves a certs:write holder
// cannot configure a ticket-status-deciding schedule without certs:issue.
func TestN0026StatusIntakeScheduleNeedsIssueAuthority(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	scope := authz.Scope{TenantID: tenantID}
	writer := authz.Principal{TenantID: tenantID, Subject: "writer", Grants: []authz.Grant{{
		Role: authz.Role{Name: "writer", Permissions: []authz.Permission{authz.CertsWrite}}, Scope: scope}}}
	issuer := authz.Principal{TenantID: tenantID, Subject: "issuer", Grants: []authz.Grant{{
		Role: authz.Role{Name: "issuer", Permissions: []authz.Permission{authz.CertsWrite, authz.CertsIssue}}, Scope: scope}}}
	err := requireIssueForStatusIntake(writer, tenantID, "servicenow", "change_request")
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("writer on a status table: err = %v, want 403", err)
	}
	if err := requireIssueForStatusIntake(writer, tenantID, "servicenow", "incident"); err != nil {
		t.Fatalf("incident intake does not decide requests: %v", err)
	}
	if err := requireIssueForStatusIntake(writer, tenantID, "jira", "change_request"); err != nil {
		t.Fatalf("jira intake is not status-deciding: %v", err)
	}
	if err := requireIssueForStatusIntake(issuer, tenantID, "servicenow", "change_request"); err != nil {
		t.Fatalf("issuer was refused: %v", err)
	}
}
