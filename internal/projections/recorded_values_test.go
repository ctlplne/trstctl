// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"maps"
	"testing"
)

// A value that the last release does not know is recorded beside one that it takes, and
// comes back whole.
func TestRecordedValuesKeepTheNewValueBesideAReleasedOne(t *testing.T) {
	observed := EnrollmentDiagnosticObserved{Cause: "request_malformed", Remediation: "check the client"}
	observed.RecordCause()
	if observed.Cause != "unknown" || observed.Remediation != "" || observed.RefinedCause != "request_malformed" || observed.RefinedRemediation != "check the client" {
		t.Fatalf("diagnostic = %+v", observed)
	}
	released := EnrollmentDiagnosticObserved{Cause: "rate_limited", Remediation: "wait"}
	released.RecordCause()
	if released.Cause != "rate_limited" || released.RefinedCause != "" {
		t.Fatalf("diagnostic of a released cause = %+v", released)
	}

	var erased PrivacySubjectErased
	counts := map[string]int{"owners": 1, "person_columns": 4}
	erased.SetCounts(counts)
	if erased.PersonColumnRows == nil || *erased.PersonColumnRows != 4 || len(erased.Counts) != 1 || !maps.Equal(erased.AllCounts(), counts) {
		t.Fatalf("erasure counts = %+v", erased)
	}

	eventType, role := RecordedTenantCustomRole(TenantCustomRoleUpserted{Name: "signers", Permissions: []string{"keys:read", "keys:sign"}})
	if eventType != EventTenantCustomRoleUpserted || len(role.Permissions) != 1 || len(role.AddedPermissions) != 1 {
		t.Fatalf("role = %s %+v", eventType, role)
	}
	if eventType, role = RecordedTenantCustomRole(TenantCustomRoleUpserted{Name: "signers", Permissions: []string{"keys:sign"}}); eventType != EventTenantCustomRoleDefined || len(role.Permissions) != 1 {
		t.Fatalf("signing-only role = %s %+v", eventType, role)
	}
}
