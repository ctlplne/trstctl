// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"trstctl.com/trstctl/ee/enterpriseauth/scim"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
)

// After a directory deletes a person, no such user is left for it (RFC 7644 section
// 3.6), and it can create them again: with the login subject they had, or as someone who
// is hired again gets, with a new one and the user name they had. A person whom it only
// deactivates stays readable as inactive and keeps their user name.
func TestServedSCIMDeletedUserIsGoneAndCanComeBack(t *testing.T) {
	const token = "scim-deleted-user-fixture-token" // #nosec G101 -- fabricated test credential (CWE-798)
	d := newSCIMDeployment(t, token, config.SCIMToken{SubjectAttribute: "externalId"})
	command := 0
	call := func(method, path string, body any, want int) scim.User {
		t.Helper()
		command++
		key := ""
		if method != http.MethodGet {
			key = "deleted-user-" + strconv.Itoa(command)
		}
		got := doSCIM(t, d.ts, method, "/scim/v2"+path, token, key, body)
		if got.Code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, got.Code, got.Body, want)
		}
		var user scim.User
		if got.Body.Len() != 0 && json.Unmarshal(got.Body.Bytes(), &user) != nil {
			t.Fatalf("%s %s answered %s", method, path, got.Body)
		}
		return user
	}
	user := func(subject, name string) map[string]any {
		return map[string]any{"schemas": []string{scim.SchemaUser}, "userName": name, "externalId": subject, "active": true,
			"name": map[string]string{"givenName": "Ada", "familyName": "Byron"}}
	}
	patch := func(path string, value any) map[string]any {
		return map[string]any{"schemas": []string{scim.SchemaPatchOp}, "Operations": []map[string]any{{"op": "replace", "path": path, "value": value}}}
	}
	listed := func(name string) int {
		t.Helper()
		got := doSCIM(t, d.ts, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`userName eq "`+name+`"`), token, "", nil)
		var list struct {
			TotalResults int `json:"totalResults"`
		}
		if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &list) != nil {
			t.Fatalf("list = %d %s", got.Code, got.Body)
		}
		return list.TotalResults
	}

	const name = "ada@example.test"
	if created := call(http.MethodPost, "/Users", user("first-hire", name), http.StatusCreated); created.DisplayName != "Ada Byron" {
		t.Fatalf("a name sent in parts is shown as %q", created.DisplayName)
	}
	call(http.MethodPost, "/Groups", a207Group("viewer", "first-hire"), http.StatusCreated)
	call(http.MethodPatch, "/Users/first-hire", patch("active", false), http.StatusOK)
	if inactive := call(http.MethodGet, "/Users/first-hire", nil, http.StatusOK); inactive.Active || listed(name) != 1 {
		t.Fatalf("a deactivated person = %+v, listed %d times", inactive, listed(name))
	}
	call(http.MethodPost, "/Users", user("second-hire", name), http.StatusConflict)
	call(http.MethodPatch, "/Users/first-hire", patch("active", true), http.StatusOK)

	call(http.MethodDelete, "/Users/first-hire", nil, http.StatusNoContent)
	call(http.MethodGet, "/Users/first-hire", nil, http.StatusNotFound)
	call(http.MethodPut, "/Users/first-hire", user("first-hire", name), http.StatusNotFound)
	call(http.MethodPatch, "/Users/first-hire", patch("active", true), http.StatusNotFound)
	call(http.MethodDelete, "/Users/first-hire", nil, http.StatusNotFound)
	if listed(name) != 0 {
		t.Fatal("a deleted person is still listed")
	}
	// The directory takes a person out of their groups after deleting them.
	call(http.MethodPatch, "/Groups/viewer", map[string]any{"schemas": []string{scim.SchemaPatchOp},
		"Operations": []map[string]any{{"op": "remove", "path": `members[value eq "first-hire"]`}}}, http.StatusOK)

	if again := call(http.MethodPost, "/Users", user("second-hire", name), http.StatusCreated); !again.Active || again.ID != "second-hire" {
		t.Fatalf("the person hired again = %+v", again)
	}
	call(http.MethodPost, "/Users", user("first-hire", name), http.StatusConflict)
	call(http.MethodPost, "/Users", user("first-hire", "ada.byron@example.test"), http.StatusCreated)

	if err := projections.New(d.st).Rebuild(t.Context(), d.log); err != nil {
		t.Fatal(err)
	}
	for subject, want := range map[string]string{"first-hire": "ada.byron@example.test", "second-hire": name} {
		member, err := d.st.GetTenantMember(t.Context(), a207Tenant, subject)
		if err != nil || member.Status != "active" || len(member.Roles) != 0 || member.SCIM == nil || member.SCIM.UserName != want {
			t.Fatalf("%s after a rebuild = %+v, %v; want an active person named %s without the old role", subject, member, err, want)
		}
	}
}
