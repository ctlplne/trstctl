// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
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

// TestC0087ConnectorTargetRebindOverExistingRouteRefused proves an issued
// identity cannot be repointed to a different target through the bind route.
func TestC0087ConnectorTargetRebindOverExistingRouteRefused(t *testing.T) {
	bound := store.Identity{ID: "i", Status: "deployed", Attributes: []byte(`{"deployment_target_id":"t1"}`)}
	for _, tc := range []struct {
		name   string
		id     store.Identity
		target string
		want   bool
	}{
		{"different target on deployed", bound, "t2", true},
		{"same target is idempotent", bound, "t1", false},
		{"requested identity may choose again", store.Identity{ID: "i", Status: "requested", Attributes: bound.Attributes}, "t2", false},
		{"unbound identity", store.Identity{ID: "i", Status: "deployed"}, "t2", false},
	} {
		err := requireNoRouteOverwrite(tc.id, tc.target)
		if (err != nil) != tc.want {
			t.Errorf("%s: err = %v, want refusal %v", tc.name, err, tc.want)
		}
		if err != nil {
			if ae, ok := err.(*apiError); !ok || ae.status != http.StatusConflict {
				t.Errorf("%s: not a 409: %v", tc.name, err)
			}
		}
	}
}

// TestC0087TargetRepointNeedsRebindAuthority proves editing where a target
// delivers counts as a redirect, while a rename does not, and that the
// redirect needs identities:write and certs:issue.
func TestC0087TargetRepointNeedsRebindAuthority(t *testing.T) {
	current := store.DeploymentTarget{Type: "nginx", Config: json.RawMessage(`{"host":"a", "path":"/etc/x"}`)}
	if connectorTargetDestinationChanged(current, "nginx", json.RawMessage(`{"host":"a","path":"/etc/x"}`)) {
		t.Fatal("whitespace-only config difference counted as a redirect")
	}
	if !connectorTargetDestinationChanged(current, "nginx", json.RawMessage(`{"host":"b","path":"/etc/x"}`)) {
		t.Fatal("a new host was not counted as a redirect")
	}
	if !connectorTargetDestinationChanged(current, "apache", current.Config) {
		t.Fatal("a new connector was not counted as a redirect")
	}
	scope := authz.Scope{TenantID: gateTenant}
	ctxFor := func(perms ...authz.Permission) context.Context {
		p := authz.Principal{TenantID: gateTenant, Subject: "p",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: scope}}}
		return context.WithValue(context.Background(), principalCtxKey, p)
	}
	if err := requireTargetRepointAuthority(ctxFor(authz.ConnectorsWrite, authz.IdentitiesWrite), gateTenant); err == nil {
		t.Fatal("repoint without certs:issue accepted")
	} else if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("not a 403: %v", err)
	}
	if err := requireTargetRepointAuthority(ctxFor(authz.ConnectorsWrite, authz.IdentitiesWrite, authz.CertsIssue), gateTenant); err != nil {
		t.Fatalf("full authority refused: %v", err)
	}
}
