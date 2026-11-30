// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

func TestRightSizeOperationUsesFindingTarget(t *testing.T) {
	finding := nhiOverPrivilegeFinding{InventoryID: "identity/resource-1", Ref: "provider/resource-1"}
	for _, requested := range []string{"", " provider/resource-1 "} {
		target, err := rightSizeFindingTarget(finding, requested)
		if err != nil || target != finding.Ref {
			t.Fatalf("finding target = %q, %v; want %q", target, err, finding.Ref)
		}
	}
	for _, requested := range []string{finding.InventoryID, "provider/resource-2"} {
		if _, err := rightSizeFindingTarget(finding, requested); err == nil || err.(*apiError).status != http.StatusBadRequest {
			t.Fatalf("different target %q result = %v, want 400", requested, err)
		}
	}
	finding.Ref = ""
	if target, err := rightSizeFindingTarget(finding, ""); err != nil || target != finding.InventoryID {
		t.Fatalf("inventory fallback = %q, %v; want %q", target, err, finding.InventoryID)
	}
	if _, err := rightSizeFindingTarget(nhiOverPrivilegeFinding{}, ""); err == nil {
		t.Fatal("finding without a target was accepted")
	}
}

func TestRightSizeFindingSelectorsIdentifyOneRecord(t *testing.T) {
	findings := []nhiOverPrivilegeFinding{
		{InventoryID: "identity/resource-1", Ref: "provider/resource-1"},
		{InventoryID: "identity/resource-2", Ref: "provider/resource-2"},
	}
	selected, err := selectRightSizeFinding(findings, "identity/resource-1", "resource-1")
	if err != nil || selected.InventoryID != findings[0].InventoryID {
		t.Fatalf("selected finding = %+v, %v", selected, err)
	}
	if _, err := selectRightSizeFinding(findings, "identity/resource-1", "provider/resource-2"); err == nil || err.(*apiError).status != http.StatusBadRequest {
		t.Fatalf("different selectors result = %v, want 400", err)
	}
	if _, err := selectRightSizeFinding(findings, "identity/missing", "resource-1"); err == nil {
		t.Fatal("missing inventory record was accepted")
	}
}

func TestRightSizeConnectorSelectionNeedsManagementAuthority(t *testing.T) {
	const tenant = "tenant-1"
	principal := authz.Principal{
		TenantID: tenant,
		Grants: []authz.Grant{{
			Role:  authz.Role{Name: "incident-operator", Permissions: []authz.Permission{authz.IncidentsWrite}},
			Scope: authz.Scope{TenantID: tenant},
		}},
	}
	for _, requested := range []string{"", "least-privilege"} {
		connector, err := rightSizeConnector(principal, tenant, requested)
		if err != nil || connector != "least-privilege" {
			t.Fatalf("default connector = %q, %v", connector, err)
		}
	}
	if _, err := rightSizeConnector(principal, tenant, "alternate"); err == nil || err.(*apiError).status != http.StatusForbidden {
		t.Fatalf("non-default connector result = %v, want 403", err)
	}
	principal.Grants = append(principal.Grants, authz.Grant{
		Role:  authz.Role{Name: "connector-manager", Permissions: []authz.Permission{authz.ConnectorsWrite}},
		Scope: authz.Scope{TenantID: tenant},
	})
	if connector, err := rightSizeConnector(principal, tenant, "alternate"); err != nil || connector != "alternate" {
		t.Fatalf("managed connector = %q, %v", connector, err)
	}
	if _, err := rightSizeConnector(principal, "other-tenant", "alternate"); err == nil {
		t.Fatal("connector management authority crossed tenant")
	}
}

func TestOwnerRemediationUsesActionConnector(t *testing.T) {
	action := ownerRemediationAction{Connector: "least-privilege"}
	for _, requested := range []string{"", " least-privilege "} {
		connector, err := ownerRemediationConnector(action, requested)
		if err != nil || connector != action.Connector {
			t.Fatalf("action connector = %q, %v", connector, err)
		}
	}
	if _, err := ownerRemediationConnector(action, "alternate"); err == nil {
		t.Fatal("different action connector was accepted")
	}
	if _, err := ownerRemediationConnector(ownerRemediationAction{}, ""); err == nil {
		t.Fatal("missing action connector was accepted")
	}
}
