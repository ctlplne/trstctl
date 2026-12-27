// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"net/http"
	"regexp"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/server"
)

// Where two people decide, a directory group gives a role that decides or administers only
// after two people approved that the group gives it. Other roles the directory decides alone.
func TestServedSCIMGroupGivesADecidingRoleOnlyAfterTwoPeople(t *testing.T) {
	const scimToken = "two-people-scim-token" // #nosec G101 -- fabricated fixture credential; the test needs the shape, no value is real (CWE-798)
	d := newSCIMDeploymentWith(t, scimToken, config.SCIMToken{GroupRoles: map[string]string{"platform-team": "admin"}},
		func(deps *server.Deps) { deps.RequireApproval, deps.RequiredApprovals = true, 1 })
	approvers := []string{}
	for _, name := range []string{"approver-one", "approver-two"} {
		approvers = append(approvers, seedServedAPIToken(t, t.Context(), d.st, a207Tenant, name,
			[]string{string(authz.AccessRead), string(authz.AccessWrite)}))
	}
	for _, name := range []string{"alice@example.com", "bob@example.com"} {
		user := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": name, "active": true}
		if res := doSCIM(t, d.ts, http.MethodPost, "/scim/v2/Users", scimToken, "user-"+name, user); res.Code != http.StatusCreated {
			t.Fatalf("create %s = %d %s", name, res.Code, res.Body.Bytes())
		}
	}
	roles := func(subject string) []string {
		member, err := d.st.GetTenantMember(t.Context(), a207Tenant, subject)
		if err != nil {
			t.Fatal(err)
		}
		return member.Roles
	}
	push := func(key, group, subject string) *scimTestResponse {
		return doSCIM(t, d.ts, http.MethodPost, "/scim/v2/Groups", scimToken, key, a207Group(group, subject))
	}
	if res := push("viewers", "viewer", "alice@example.com"); res.Code != http.StatusCreated || !slices.Contains(roles("alice@example.com"), "viewer") {
		t.Fatalf("a role that decides nothing = %d %s", res.Code, res.Body.Bytes())
	}
	var request string
	for _, group := range []string{"platform-team", "operator"} {
		res := push("first-"+group, group, "alice@example.com")
		found := regexp.MustCompile(`request ([0-9a-f-]{36})`).FindSubmatch(res.Body.Bytes())
		if res.Code != http.StatusForbidden || found == nil {
			t.Fatalf("group %s before two people approved = %d %s", group, res.Code, res.Body.Bytes())
		}
		if group == "platform-team" {
			request = string(found[1])
		}
	}
	if got := roles("alice@example.com"); slices.Contains(got, "admin") || slices.Contains(got, "operator") {
		t.Fatalf("the directory alone gave %v", got)
	}
	waiting, err := d.st.GetOperationApproval(t.Context(), a207Tenant, request)
	if err != nil {
		t.Fatal(err)
	}
	for i, approver := range approvers {
		if res := push("early", "platform-team", "alice@example.com"); res.Code != http.StatusForbidden {
			t.Fatalf("with %d approvals = %d %s", i, res.Code, res.Body.Bytes())
		}
		if code, body := doBearer(t, d.ts, http.MethodPost, "/api/v1/approval-requests/"+request+"/approvals", approver,
			"approve-mapping-"+approver[len(approver)-8:], map[string]any{"intent_digest": waiting.IntentDigest}); code != http.StatusOK {
			t.Fatalf("approve %d = %d %s", i, code, body)
		}
	}
	// The mapping stands from then on, for this member and the next.
	for _, subject := range []string{"alice@example.com", "bob@example.com"} {
		if res := push("after-"+subject, "platform-team", subject); res.Code != http.StatusCreated || !slices.Contains(roles(subject), "admin") {
			t.Fatalf("%s after two people approved = %d %s, roles %v", subject, res.Code, res.Body.Bytes(), roles(subject))
		}
	}
}
