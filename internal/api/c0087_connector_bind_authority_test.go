// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// TestC0087ConnectorTargetBindNeedsIdentityAndIssueAuthority proves a bind that
// redirects an identity's next renewal is not reachable with connectors:write
// alone.
func TestC0087ConnectorTargetBindNeedsIdentityAndIssueAuthority(t *testing.T) {
	scope := authz.Scope{TenantID: gateTenant}
	ctxFor := func(perms ...authz.Permission) context.Context {
		p := authz.Principal{TenantID: gateTenant, Subject: "p",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: scope}}}
		return context.WithValue(context.Background(), principalCtxKey, p)
	}
	deployed := store.Identity{ID: "i", Status: "deployed"}
	requested := store.Identity{ID: "i", Status: "requested"}

	for _, tc := range []struct {
		name string
		ctx  context.Context
		id   store.Identity
		want int
	}{
		{"connectors only", ctxFor(authz.ConnectorsWrite), requested, http.StatusForbidden},
		{"identities without issue on a deployed identity", ctxFor(authz.ConnectorsWrite, authz.IdentitiesWrite), deployed, http.StatusForbidden},
		{"identities on an unissued identity", ctxFor(authz.ConnectorsWrite, authz.IdentitiesWrite), requested, 0},
		{"identities and issue on a deployed identity", ctxFor(authz.ConnectorsWrite, authz.IdentitiesWrite, authz.CertsIssue), deployed, 0},
	} {
		err := requireIdentityConnectorBindAuthority(tc.ctx, gateTenant, tc.id)
		if tc.want == 0 {
			if err != nil {
				t.Errorf("%s: refused: %v", tc.name, err)
			}
			continue
		}
		ae, ok := err.(*apiError)
		if !ok || ae.status != tc.want {
			t.Errorf("%s: err = %v, want %d", tc.name, err, tc.want)
		}
	}
}
