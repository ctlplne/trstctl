// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/ee/enterpriseauth/scim"
	"trstctl.com/trstctl/internal/crypto"
)

// When the Provider license has run out, the directory can still deactivate operators and
// take roles away. It cannot add or reactivate an operator or give a role.
func TestProviderSCIMAfterTheLicenseRanOutStillTakesOperatorsAway(t *testing.T) {
	access := newAUD58AccessStore()
	mutations := &aud58MutationSink{store: access}
	token := "lapsed-provider-scim-secret" // #nosec G101 -- deterministic non-deployable test bearer (CWE-798).
	config := Config{License: providerLicense(t, 10), Mutations: mutations, Access: access,
		SCIM: &SCIMConfig{Tokens: []SCIMToken{{Name: "okta", TokenHash: crypto.SHA256Hex([]byte(token))}}}}
	current := NewHandler(config)
	config.License = readOnlyConsentLicense(t)
	lapsed := NewHandler(config)
	call := func(h http.Handler, method, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/provider/scim/v2"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s %s = %d %s, want %d", method, path, body, rec.Code, rec.Body.String(), want)
		}
		if want == http.StatusForbidden && !strings.Contains(rec.Body.String(), "license") {
			t.Fatalf("%s %s is refused without saying why: %s", method, path, rec.Body.String())
		}
		return rec.Body.String()
	}
	user := func(name, role, active string) string {
		return `{"schemas":["` + scim.SchemaUser + `"],"externalId":"` + name + `","userName":"` + name + `@example.test","active":` + active +
			`,"roles":[{"value":"` + role + `"}]}`
	}
	ids := map[string]string{}
	for _, name := range []string{"patched", "deleted", "grouped", "lowered", "raised", "gone"} {
		role := "admin"
		if name == "raised" {
			role = "operator"
		}
		call(current, http.MethodPost, "/Users", user(name, role, "true"), http.StatusCreated)
		row, err := access.ResolveOperator(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = row.ID
	}
	patch := func(ops string) string { return `{"schemas":["` + scim.SchemaPatchOp + `"],"Operations":` + ops + `}` }
	call(current, http.MethodDelete, "/Users/"+ids["gone"], "", http.StatusNoContent)

	call(lapsed, http.MethodPatch, "/Users/"+ids["patched"], patch(`[{"op":"Replace","path":"active","value":"False"}]`), http.StatusOK)
	call(lapsed, http.MethodDelete, "/Users/"+ids["deleted"], "", http.StatusNoContent)
	call(lapsed, http.MethodPut, "/Users/"+ids["lowered"], user("lowered", "operator", "true"), http.StatusOK)
	call(lapsed, http.MethodPost, "/Users", user("new", "operator", "true"), http.StatusForbidden)
	call(lapsed, http.MethodPut, "/Users/"+ids["raised"], user("raised", "admin", "true"), http.StatusForbidden)
	call(lapsed, http.MethodPut, "/Users/"+ids["gone"], user("gone", "admin", "true"), http.StatusForbidden)
	call(lapsed, http.MethodPatch, "/Groups/admin", patch(`[{"op":"add","path":"members","value":[{"value":"`+ids["raised"]+`"},{"value":"nobody"}]},`+
		`{"op":"remove","path":"members","value":[{"value":"`+ids["grouped"]+`"}]}]`), http.StatusForbidden)
	bulk := `{"schemas":["` + scim.SchemaBulkRequest + `"],"failOnErrors":1,"Operations":[` +
		`{"method":"POST","path":"/Users","bulkId":"n","data":` + user("bulk", "operator", "true") + `},` +
		`{"method":"DELETE","path":"/Users/` + ids["lowered"] + `"}]}`
	call(lapsed, http.MethodPost, "/Bulk", bulk, http.StatusOK)

	for name, want := range map[string]struct {
		active bool
		role   OperatorRole
	}{"patched": {false, OperatorAdmin}, "deleted": {false, OperatorAdmin}, "grouped": {true, ""},
		"lowered": {false, OperatorOperator}, "raised": {true, OperatorOperator}, "gone": {false, OperatorAdmin}} {
		row, err := access.ResolveOperator(t.Context(), name)
		if err != nil || row.Active != want.active || (want.active && row.Role != want.role) {
			t.Errorf("%s = active %v role %q, %v; want active %v role %q", name, row.Active, row.Role, err, want.active, want.role)
		}
	}
	for _, name := range []string{"new", "bulk"} {
		if row, err := access.ResolveOperator(t.Context(), name); err == nil {
			t.Errorf("an operator was added after the license ran out: %+v", row)
		}
	}
}
