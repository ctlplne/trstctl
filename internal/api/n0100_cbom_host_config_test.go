// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestN0100HostConfigScanNeedsPlatformPermission proves the agent and MCP
// roles (discovery:write holders) cannot select control-plane host files.
func TestN0100HostConfigScanNeedsPlatformPermission(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	scope := authz.Scope{TenantID: tenantID}
	a := &API{}
	for _, name := range []string{"agent", "mcp"} {
		role := authz.BuiltinRoles()[name]
		p := authz.Principal{TenantID: tenantID, Subject: name, Grants: []authz.Grant{{Role: role, Scope: scope}}}
		if !p.Can(authz.DiscoveryWrite, scope) {
			t.Fatalf("%s fixture lacks discovery:write", name)
		}
		err := a.requireHostConfigPermission(context.WithValue(context.Background(), principalCtxKey, p), tenantID)
		if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
			t.Fatalf("%s: err = %v, want 403", name, err)
		}
	}
	admin := authz.Principal{TenantID: tenantID, Subject: "admin", Grants: []authz.Grant{{Role: authz.BuiltinRoles()["admin"], Scope: scope}}}
	if err := a.requireHostConfigPermission(context.WithValue(context.Background(), principalCtxKey, admin), tenantID); err != nil {
		t.Fatalf("admin refused: %v", err)
	}
}
