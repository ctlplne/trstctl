// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

// M0024: a role holding privacy:write without access:write cannot erase (and so
// offboard) a member.
func TestM0024ErasureNeedsAccessWrite(t *testing.T) {
	officer := authz.Role{Name: "privacy-officer", Permissions: []authz.Permission{authz.PrivacyWrite}}
	h := New(nil, orchestrator.NewMemoryIdempotency(), nil, WithInsecureHeaderResolver(), WithRoles(officer))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/privacy/subject-erasures",
		strings.NewReader(`{"subject":"admin@example.test","reason":"data subject request"}`))
	req.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
	req.Header.Set("X-Subject", "officer@example.test")
	req.Header.Set("X-Roles", "privacy-officer")
	req.Header.Set("Idempotency-Key", "m0024-erasure")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "access:write") {
		t.Fatalf("erasure by a privacy-only role = %d %s, want 403 naming access:write", rec.Code, rec.Body.String())
	}
}

// TestM0024ErasureGuardRecognizesAdministratorRoles proves the last-administrator
// guard identifies a wildcard role, built in or tenant-defined, and not a narrow one.
func TestM0024ErasureGuardRecognizesAdministratorRoles(t *testing.T) {
	admin := authz.Role{Name: "root", Permissions: []authz.Permission{authz.Wildcard}}
	narrow := authz.Role{Name: "reader", Permissions: []authz.Permission{authz.PrivacyWrite}}
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil, WithRoles(admin, narrow))
	none := func(string) ([]string, error) { return nil, pgx.ErrNoRows }
	for _, c := range []struct {
		roles  []string
		custom func(string) ([]string, error)
		want   bool
	}{
		{[]string{"root"}, none, true},
		{[]string{"reader"}, none, false},
		{[]string{"reader", "root"}, none, true},
		{[]string{"tenant-all"}, func(string) ([]string, error) { return []string{string(authz.Wildcard)}, nil }, true},
		{[]string{"gone"}, none, false},
	} {
		got, err := a.memberRolesAllowWildcard(c.roles, c.custom)
		if err != nil || got != c.want {
			t.Errorf("%v = %v, %v; want %v", c.roles, got, err, c.want)
		}
	}
}
