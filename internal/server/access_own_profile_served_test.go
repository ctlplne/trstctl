// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
)

// The only administrator can set their own mail address even though nobody may
// change their roles, and no member can use the route to change authority.
func TestServedMemberSetsOwnContactDetailsWithoutChangingRoles(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "member-admin", []string{string(authz.Wildcard)})
	upsertMember(t, h.ts, admin, "alice", []string{"admin"})
	alice := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "alice", []string{string(authz.Wildcard)})

	code, body := doBearer(t, h.ts, http.MethodPut, "/api/v1/access/members/alice", alice, "alice-self-upsert",
		map[string]any{"roles": []string{"admin"}, "source": "manual"})
	if code != http.StatusForbidden {
		t.Fatalf("self upsert = %d, want 403; body=%s", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPut, "/api/v1/access/profile", alice, "alice-profile",
		map[string]any{"display_name": "Alice Admin", "email": "alice@example.test"})
	if code != http.StatusOK {
		t.Fatalf("own profile = %d, want 200; body=%s", code, body)
	}
	member, err := h.store.GetTenantMember(t.Context(), h.tenant, "alice")
	if err != nil || member.Email != "alice@example.test" || member.DisplayName != "Alice Admin" ||
		len(member.Roles) != 1 || member.Roles[0] != "admin" || member.Source != "manual" || member.Status != "active" {
		t.Fatalf("member after own profile = %+v, err=%v", member, err)
	}

	for name, email := range map[string]string{"two addresses": "a@example.test, b@example.test", "display form": "Alice <alice@example.test>", "no domain": "alice"} {
		code, body = doBearer(t, h.ts, http.MethodPut, "/api/v1/access/profile", alice, "alice-profile-"+name,
			map[string]any{"display_name": "Alice Admin", "email": email})
		if code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400; body=%s", name, code, body)
		}
	}
	// A roles field is not part of the profile: it is dropped, never applied.
	code, body = doBearer(t, h.ts, http.MethodPut, "/api/v1/access/profile", alice, "alice-profile-roles",
		map[string]any{"display_name": "Alice", "email": "", "roles": []string{"viewer"}})
	if code != http.StatusOK {
		t.Fatalf("profile with a roles field = %d, want 200; body=%s", code, body)
	}
	member, err = h.store.GetTenantMember(t.Context(), h.tenant, "alice")
	if err != nil || len(member.Roles) != 1 || member.Roles[0] != "admin" || member.Email != "" {
		t.Fatalf("member after a profile with a roles field = %+v, err=%v", member, err)
	}

	stranger := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "not-a-member", []string{string(authz.CapabilitiesRead)})
	code, body = doBearer(t, h.ts, http.MethodPut, "/api/v1/access/profile", stranger, "stranger-profile",
		map[string]any{"display_name": "X", "email": "x@example.test"})
	if code != http.StatusForbidden {
		t.Fatalf("non-member profile = %d, want 403; body=%s", code, body)
	}
}
