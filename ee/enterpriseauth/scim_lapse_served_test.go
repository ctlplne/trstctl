// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/ee/enterpriseauth/scim"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/server"
)

// When the Enterprise license has run out, the directory can still take people away: a
// person who leaves loses their keys and sessions. It cannot add a person, reactivate
// one or add to a group.
func TestServedSCIMAfterTheLicenseRanOutStillTakesPeopleAway(t *testing.T) {
	const token = "scim-lapsed-license-fixture-token" // #nosec G101 -- fabricated test credential (CWE-798)
	var lapsed atomic.Bool
	d := newSCIMDeploymentWith(t, token, config.SCIMToken{}, func(deps *server.Deps) {
		deps.TenantAuthFactory = func(in editionseam.TenantAuthDeps) (editionseam.TenantAuthConfig, error) {
			out, err := Build(in)
			if out.SCIM != nil {
				out.SCIM.Writable = func() bool { return !lapsed.Load() }
			}
			return out, err
		}
	})
	command := 0
	call := func(method, path string, body any, want int) string {
		t.Helper()
		command++
		got := doSCIM(t, d.ts, method, "/scim/v2"+path, token, "lapse-"+strconv.Itoa(command), body)
		if got.Code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, got.Code, got.Body, want)
		}
		if want == http.StatusForbidden && !strings.Contains(got.Body.String(), "license") {
			t.Fatalf("%s %s is refused without saying why: %s", method, path, got.Body)
		}
		return got.Body.String()
	}
	user := func(name string, active any) map[string]any {
		return map[string]any{"schemas": []string{scim.SchemaUser}, "userName": name, "displayName": name, "active": active}
	}
	ops := func(operations ...map[string]any) map[string]any {
		return map[string]any{"schemas": []string{scim.SchemaPatchOp}, "Operations": operations}
	}
	member := func(value string) map[string]any { return map[string]any{"value": value} }
	const patched, replaced, deleted, stays, gone = "pat@example.test", "put@example.test", "del@example.test", "sam@example.test", "gus@example.test"
	people := []string{patched, replaced, deleted}
	type way struct{ session, key string }
	ways := map[string]way{}
	for _, name := range append(slices.Clone(people), stays, gone) {
		call(http.MethodPost, "/Users", user(name, true), http.StatusCreated)
	}
	call(http.MethodPost, "/Groups", a207Group("viewer", patched, replaced, deleted, stays), http.StatusCreated)
	call(http.MethodPatch, "/Users/"+gone, ops(map[string]any{"op": "replace", "path": "active", "value": false}), http.StatusOK)
	for _, name := range people {
		session, err := d.sessions.Issue(name, a207Tenant, name, nil)
		if err != nil {
			t.Fatal(err)
		}
		ways[name] = way{session: session, key: seedServedAPIToken(t, t.Context(), d.st, a207Tenant, name, []string{"certs:read"})}
	}
	opens := func(name string) (int, int) {
		t.Helper()
		session, _ := doSession(t, d.ts, http.MethodGet, "/api/v1/certificates", ways[name].session)
		key, _ := doBearer(t, d.ts, http.MethodGet, "/api/v1/certificates", ways[name].key, "", nil)
		return session, key
	}
	for _, name := range people {
		if session, key := opens(name); session != http.StatusOK || key != http.StatusOK {
			t.Fatalf("control: %s has session %d and key %d", name, session, key)
		}
	}

	lapsed.Store(true)

	// The spellings of Entra (a string, a capital operation) and of Okta (an object),
	// a PUT, and a deletion.
	call(http.MethodPatch, "/Users/"+patched, ops(map[string]any{"op": "Replace", "path": "active", "value": "False"}), http.StatusOK)
	call(http.MethodPut, "/Users/"+replaced, user(replaced, "false"), http.StatusOK)
	call(http.MethodDelete, "/Users/"+deleted, nil, http.StatusNoContent)
	for _, name := range people {
		if session, key := opens(name); session != http.StatusUnauthorized || key != http.StatusUnauthorized {
			t.Fatalf("%s was removed and still has session %d and key %d", name, session, key)
		}
	}
	// Adding and reactivating are refused.
	call(http.MethodPost, "/Users", user("new@example.test", true), http.StatusForbidden)
	call(http.MethodPatch, "/Users/"+gone, ops(map[string]any{"op": "replace", "value": map[string]any{"active": true}}), http.StatusForbidden)
	call(http.MethodPut, "/Users/"+gone, user(gone, true), http.StatusForbidden)
	call(http.MethodPost, "/Groups", a207Group("operator", stays), http.StatusForbidden)
	// An update that adds nothing goes through.
	call(http.MethodPut, "/Users/"+stays, user(stays, true), http.StatusOK)

	roles := func(name string) []string {
		t.Helper()
		got, err := d.st.GetTenantMember(t.Context(), a207Tenant, name)
		if err != nil {
			t.Fatal(err)
		}
		return got.Roles
	}
	// One push takes a role from somebody and adds somebody else: the removal happens.
	call(http.MethodPatch, "/Groups/viewer", ops(
		map[string]any{"op": "add", "path": "members", "value": []any{member("new@example.test")}},
		map[string]any{"op": "Remove", "path": "members", "value": []any{member(stays)}},
	), http.StatusForbidden)
	if got := roles(stays); len(got) != 0 {
		t.Fatalf("the removal in a refused push did not happen: %v", got)
	}
	call(http.MethodPatch, "/Groups/viewer", ops(map[string]any{"op": "add", "path": "members", "value": []any{member(stays)}}), http.StatusForbidden)
	if got := roles(stays); len(got) != 0 {
		t.Fatalf("a group added a role after the license ran out: %v", got)
	}
	// A bulk request that stops at its first failure still removes after a refused addition.
	bulk := map[string]any{"schemas": []string{scim.SchemaBulkRequest}, "failOnErrors": 1, "Operations": []map[string]any{
		{"method": "POST", "path": "/Users", "bulkId": "n", "data": user("bulk@example.test", true)},
		{"method": "DELETE", "path": "/Users/" + stays},
	}}
	if answer := call(http.MethodPost, "/Bulk", bulk, http.StatusOK); !strings.Contains(answer, "license") {
		t.Fatalf("bulk = %s", answer)
	}
	if got, err := d.st.GetTenantMember(t.Context(), a207Tenant, stays); err != nil || got.Status != "offboarded" {
		t.Fatalf("the bulk deletion after a refused addition did not happen: %+v %v", got, err)
	}
}
