// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"net/http"
	"testing"
	"time"
)

// TestC0230GroupAddDoesNotReactivateDeprovisionedOperator proves adding an offboarded
// operator to a SCIM role group is refused and leaves the operator inactive.
func TestC0230GroupAddDoesNotReactivateDeprovisionedOperator(t *testing.T) {
	t.Parallel()
	access := newAUD58AccessStore()
	mutations := &aud58MutationSink{store: access}
	s := newA221SCIM(t, access, mutations, func() time.Time { return time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC) })
	id := s.create("okta-leaver")
	if rec := s.call(http.MethodDelete, "/provider/scim/v2/Users/"+id, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("offboard = %d %s", rec.Code, rec.Body.String())
	}
	if identity, err := access.ResolveOperator(t.Context(), id); err != nil || identity.Active {
		t.Fatalf("fixture: operator after offboard = %+v %v, want inactive", identity, err)
	}
	if rec := s.patch("admin", addMembers(id)); rec.Code != http.StatusBadRequest {
		t.Fatalf("group add of a deprovisioned operator = %d %s, want 400", rec.Code, rec.Body.String())
	}
	identity, err := access.ResolveOperator(t.Context(), id)
	if err != nil || identity.Active || identity.Role != "" || identity.DeprovisionedAt.IsZero() {
		t.Fatalf("operator after the refused add = %+v %v, want still offboarded with no role", identity, err)
	}
}
