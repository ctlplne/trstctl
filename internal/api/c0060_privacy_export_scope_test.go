// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// TestC0060PrivacyExportWithholdsCategoriesTheCallerCannotReadElsewhere proves a
// privacy:read caller without approvals:review or secrets:read does not receive
// approval requests or lease records in a subject export.
func TestC0060PrivacyExportWithholdsCategoriesTheCallerCannotReadElsewhere(t *testing.T) {
	scope := authz.Scope{TenantID: gateTenant}
	export := store.PrivacySubjectExport{
		Approvals: []store.PrivacyApprovalRecord{{}},
		ReadModels: []store.PrivacyReadModelRecord{
			{Table: "operation_approval_requests", ID: "1"}, {Table: "dynamic_secret_leases", ID: "2"}, {Table: "pam_sessions", ID: "3"},
		},
		Counts: map[string]int{"approvals": 1, "read_models": 3, "operation_approval_requests": 1, "dynamic_secret_leases": 1, "pam_sessions": 1},
	}
	viewer := authz.Principal{TenantID: gateTenant, Subject: "v",
		Grants: []authz.Grant{{Role: authz.Role{Name: "privacy", Permissions: []authz.Permission{authz.PrivacyRead}}, Scope: scope}}}
	got := limitPrivacyExportToPrincipal(viewer, scope, export)
	if len(got.Approvals) != 0 || len(got.ReadModels) != 1 || got.ReadModels[0].Table != "pam_sessions" {
		t.Fatalf("viewer export = %+v", got)
	}
	if got.Counts["approvals"] != 0 || got.Counts["read_models"] != 1 || got.Counts["operation_approval_requests"] != 0 || got.Counts["pam_sessions"] != 1 {
		t.Fatalf("viewer counts = %+v", got.Counts)
	}
	admin := authz.Principal{TenantID: gateTenant, Subject: "a",
		Grants: []authz.Grant{{Role: authz.Role{Name: "all", Permissions: []authz.Permission{authz.PrivacyRead, authz.SecretsRead, authz.CertsIssue}}, Scope: scope}}}
	if got := limitPrivacyExportToPrincipal(admin, scope, export); len(got.ReadModels) != 3 || len(got.Approvals) != 1 {
		t.Fatalf("a caller who holds both permissions lost records: %+v", got)
	}
}
