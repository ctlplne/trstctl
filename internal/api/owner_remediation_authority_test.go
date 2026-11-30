// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

func TestOwnerRemediationRequiresIncidentAuthority(t *testing.T) {
	const tenant = "tenant-1"
	for _, want := range []struct {
		method string
		path   string
		perm   authz.Permission
	}{
		{http.MethodGet, "/api/v1/remediation/owner-actions", authz.IncidentsRead},
		{http.MethodPost, "/api/v1/remediation/owner-actions/{id}/accept", authz.IncidentsWrite},
	} {
		found := false
		for _, route := range (&API{}).routes() {
			if route.method == want.method && route.path == want.path {
				found = true
				if route.perm != want.perm {
					t.Fatalf("%s %s permission = %q, want %q", want.method, want.path, route.perm, want.perm)
				}
			}
		}
		if !found {
			t.Fatalf("missing remediation route %s %s", want.method, want.path)
		}
	}
	role := authz.Role{Name: "owner-steward", Permissions: []authz.Permission{authz.OwnersRead, authz.OwnersWrite}}
	principal := authz.Principal{
		TenantID: tenant,
		Subject:  "owner@example.invalid",
		Grants:   []authz.Grant{{Role: role, Scope: authz.Scope{TenantID: tenant}}},
	}
	for _, accept := range []bool{false, true} {
		if ownerRemediationAuthorized(principal, tenant, accept) {
			t.Fatalf("owner stewardship granted incident action: accept=%t", accept)
		}
	}
	incidentRole := authz.Role{Name: "incident-operator", Permissions: []authz.Permission{authz.IncidentsRead, authz.IncidentsWrite}}
	principal.Grants = []authz.Grant{{Role: incidentRole, Scope: authz.Scope{TenantID: tenant}}}
	for _, accept := range []bool{false, true} {
		if !ownerRemediationAuthorized(principal, tenant, accept) {
			t.Fatalf("incident authority denied: accept=%t", accept)
		}
		if ownerRemediationAuthorized(principal, "other-tenant", accept) {
			t.Fatalf("incident authority crossed tenant: accept=%t", accept)
		}
	}

	h := New(nil, nil, nil, WithInsecureHeaderResolver(), WithRoles(role), WithRemediation())
	for _, probe := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/remediation/owner-actions?owner_id=owner-1", ""},
		{http.MethodPost, "/api/v1/remediation/owner-actions/right-size-one/accept", `{}`},
	} {
		req := httptest.NewRequest(probe.method, probe.path, strings.NewReader(probe.body))
		req.Header.Set("X-Tenant-ID", tenant)
		req.Header.Set("X-Subject", principal.Subject)
		req.Header.Set("X-Roles", role.Name)
		if probe.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "owner-action-authority")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s = %d, want 403; body=%s", probe.method, probe.path, rec.Code, rec.Body.String())
		}
	}
}

func TestOwnerRemediationUsesCurrentFindingTarget(t *testing.T) {
	finding := nhiOverPrivilegeFinding{InventoryID: "identity/resource-1", Ref: "inventory/resource-1"}
	action := ownerRemediationActionFromFinding(finding, store.Owner{ID: "owner-1"})
	for _, requested := range []string{"", " inventory/resource-1 "} {
		target, err := ownerRemediationTarget(action, requested)
		if err != nil || target != action.Target {
			t.Fatalf("finding target = %q, %v; want %q", target, err, action.Target)
		}
	}
	for _, requested := range []string{"inventory/resource-2", finding.InventoryID} {
		if _, err := ownerRemediationTarget(action, requested); err == nil {
			t.Fatalf("different target %q was accepted", requested)
		}
	}
	finding.Ref = ""
	action = ownerRemediationActionFromFinding(finding, store.Owner{ID: "owner-1"})
	if target, err := ownerRemediationTarget(action, ""); err != nil || target != finding.InventoryID {
		t.Fatalf("inventory fallback target = %q, %v; want %q", target, err, finding.InventoryID)
	}
	if _, err := ownerRemediationTarget(ownerRemediationAction{}, ""); err == nil {
		t.Fatal("missing finding target was accepted")
	}
}
