// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
)

const (
	limitedTenant    = "tenant-1"
	limitedAuthority = "ca-of-the-cluster"
	limitedRule      = "cluster-leaf"
)

func limitedTokenPrincipal() authz.Principal {
	return auth.APIToken{
		TenantID: limitedTenant, Subject: "cluster", Scopes: []string{"certs:issue"},
		AuthorityID: limitedAuthority, ProfileName: limitedRule,
	}.Principal()
}

func limitedTokenAPI() *API {
	return New(nil, nil, nil, WithPrincipalResolver(func(*http.Request) (authz.Principal, error) {
		return limitedTokenPrincipal(), nil
	}))
}

var pathParamPattern = regexp.MustCompile(`\{([^}]+)\}`)

// A limited token reaches the issue and evaluate routes of its own authority and no other
// route of the table: every route is walked through its own guard, with the scope it declares.
// Each request names the token's authority and rule wherever a route could read them, since a
// route that takes both from the request would admit the token on the strength of the names.
func TestLimitedTokenIsRefusedOnEveryRouteExceptIssueAndEvaluateOfItsAuthority(t *testing.T) {
	a := limitedTokenAPI()
	admitted := map[string]bool{
		"POST /api/v1/ca/authorities/{id}/issue":          true,
		"POST /api/v1/ca/authorities/{id}/issue/evaluate": true,
	}
	walked := 0
	for _, r := range a.routes() {
		if r.perm == "" {
			continue
		}
		walked++
		reached := false
		guarded := a.guard(r.perm, r.scope, func(w http.ResponseWriter, _ *http.Request) {
			reached = true
			w.WriteHeader(http.StatusNoContent)
		})
		path := pathParamPattern.ReplaceAllStringFunc(r.path, func(m string) string {
			return pathValueForWalk(m)
		})
		query := "?issuer_id=" + limitedAuthority + "&authority_id=" + limitedAuthority + "&profile=" + limitedRule + "&profile_name=" + limitedRule
		req := httptest.NewRequest(r.method, path+query, strings.NewReader(`{
			"issuer": "`+limitedAuthority+`", "issuer_id": "`+limitedAuthority+`", "ca_id": "`+limitedAuthority+`", "authority_id": "`+limitedAuthority+`",
			"profile": "`+limitedRule+`", "profile_name": "`+limitedRule+`"}`))
		for _, name := range pathParamPattern.FindAllStringSubmatch(r.path, -1) {
			req.SetPathValue(name[1], pathValueForWalk(name[0]))
		}
		req.Header.Set("Idempotency-Key", "k")
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		key := r.method + " " + r.path
		if admitted[key] {
			if rec.Code != http.StatusNoContent || !reached {
				t.Errorf("%s: a limited token should reach it for its own authority, got %d: %s", key, rec.Code, rec.Body.String())
			}
			continue
		}
		if rec.Code != http.StatusForbidden || reached {
			t.Errorf("%s: a limited token got %d (reached=%v), want 403: %s", key, rec.Code, reached, rec.Body.String())
		}
	}
	if walked < 300 {
		t.Fatalf("walked only %d guarded routes; the route table was not walked", walked)
	}
}

// The Vault-compatible routes have a guard of their own, and some of them ask for a permission
// only in the handler. A limited token reaches none of them.
func TestLimitedTokenIsRefusedOnEveryVaultCompatibleRoute(t *testing.T) {
	a := limitedTokenAPI()
	walked := 0
	for _, r := range allVaultCompatRoutes() {
		if !r.tokenRequired {
			continue
		}
		walked++
		req := httptest.NewRequest(r.method, r.samplePath, strings.NewReader(`{"value":"x"}`))
		rec := httptest.NewRecorder()
		r.handler(a)(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "does nothing else") {
			t.Errorf("%s %s: a limited token got %d %s", r.method, r.pattern, rec.Code, rec.Body.String())
		}
	}
	if walked < 60 {
		t.Fatalf("walked only %d routes", walked)
	}
}

// A path that is no engine's belongs to the cubbyhole, with the permission of the cubbyhole.
func TestCubbyholeBehindTheEngineRoutesAsksForItsPermission(t *testing.T) {
	for _, tc := range []struct {
		scope, method string
	}{{"certs:read", http.MethodPost}, {"certs:read", http.MethodGet}, {"secrets:read", http.MethodPost}, {"secrets:read", http.MethodDelete}} {
		a := New(nil, nil, nil, WithPrincipalResolver(func(*http.Request) (authz.Principal, error) {
			return auth.APIToken{TenantID: limitedTenant, Subject: "reader", Scopes: []string{tc.scope}}.Principal(), nil
		}))
		rec := httptest.NewRecorder()
		a.vaultEngineConfigCubbyhole(rec, httptest.NewRequest(tc.method, "/v1/cubbyhole/config/note", strings.NewReader(`{"value":"x"}`)), "config", "note")
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s with %s = %d %s, want 403", tc.method, tc.scope, rec.Code, rec.Body.String())
		}
	}
}

// pathValueForWalk names the token's rule where a path names a rule, and its authority elsewhere.
func pathValueForWalk(param string) string {
	if strings.Contains(param, "name") || strings.Contains(param, "profile") {
		return limitedRule
	}
	return limitedAuthority
}

func TestLimitedTokenIssuesOnlyUnderItsRuleAndAuthority(t *testing.T) {
	a := limitedTokenAPI()
	cases := []struct {
		name, authority, body string
		want                  int
		say                   string
	}{
		{"no rule named gets the token's rule", limitedAuthority, `{}`, http.StatusNoContent, ""},
		{"its own rule named", limitedAuthority, `{"profile_name":"` + limitedRule + `"}`, http.StatusNoContent, ""},
		{"another rule", limitedAuthority, `{"profile_name":"anything-goes"}`, http.StatusForbidden, limitedRule},
		{"another authority", "some-other-ca", `{}`, http.StatusForbidden, limitedAuthority},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, suffix := range []string{"/issue", "/issue/evaluate"} {
				guarded := a.guard(authz.CertsIssue, a.scopeLeafIssuance, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				})
				req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/authorities/"+c.authority+suffix, strings.NewReader(c.body))
				req.SetPathValue("id", c.authority)
				rec := httptest.NewRecorder()
				guarded.ServeHTTP(rec, req)
				if rec.Code != c.want {
					t.Fatalf("%s%s = %d, want %d: %s", c.authority, suffix, rec.Code, c.want, rec.Body.String())
				}
				if c.say != "" && !strings.Contains(rec.Body.String(), c.say) {
					t.Fatalf("the refusal does not say what the token is for (%q): %s", c.say, rec.Body.String())
				}
			}
		})
	}
}
