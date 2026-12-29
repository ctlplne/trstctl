// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// An operator holds access:write, yet revoking an administrator's access keys
// would cut the administrator's automation. A caller revokes their own keys
// and those of subjects whose authority does not exceed theirs; an
// administrator revokes any.
func TestServedTokenRevocationFollowsMemberAuthority(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "root-admin", []string{string(authz.Wildcard)})
	perms := authz.BuiltinRoles()["operator"].Permissions
	scopes := make([]string, len(perms))
	for i, permission := range perms {
		scopes[i] = string(permission)
	}
	operator := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "ops-operator", scopes)
	upsertMember(t, h.ts, admin, "ops-operator", []string{"operator"})
	upsertMember(t, h.ts, admin, "automation-admin", []string{"admin"})
	upsertMember(t, h.ts, admin, "report-viewer", []string{"viewer"})
	seedServedAPIToken(t, t.Context(), h.store, h.tenant, "automation-admin", []string{string(authz.Wildcard)})
	seedServedAPIToken(t, t.Context(), h.store, h.tenant, "report-viewer", []string{"access:read"})

	revoke := func(caller, id, key string) int {
		code, _ := doBearer(t, h.ts, http.MethodDelete, "/api/v1/access/api-tokens/"+id, caller, key, nil)
		return code
	}
	tokens := func(subject string) string {
		list, err := h.store.ListAPITokensPage(t.Context(), h.tenant, store.ZeroUUID, subject, false, 10)
		if err != nil || len(list) == 0 {
			t.Fatalf("no live key for %s: %v", subject, err)
		}
		return list[0].ID
	}
	if code := revoke(operator, tokens("automation-admin"), "operator-revokes-admin"); code != http.StatusForbidden {
		t.Fatalf("operator revoking an administrator's key = %d, want 403", code)
	}
	if code := revoke(operator, tokens("report-viewer"), "operator-revokes-viewer"); code != http.StatusNoContent {
		t.Fatalf("operator revoking a narrower subject's key = %d, want 204", code)
	}
	if code := revoke(operator, tokens("ops-operator"), "operator-revokes-own"); code != http.StatusNoContent {
		t.Fatalf("operator revoking their own key = %d, want 204", code)
	}
	if code := revoke(admin, tokens("automation-admin"), "admin-revokes-admin"); code != http.StatusNoContent {
		t.Fatalf("administrator revoking a key = %d, want 204", code)
	}
}
