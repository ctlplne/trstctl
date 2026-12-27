// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

// C0216: an IdP-initiated logout carries the NameID and nothing else. A
// session whose subject came from an attribute, or whose tenant came from a
// claim or a group mapping, is found by the IdP and NameID its sign-in
// recorded, and a logout for a name with nothing on record is not answered
// as a success.
func TestC0216SAMLLogoutFindsSessionsByTheIdPsNameForThem(t *testing.T) {
	const idp, otherTenant = "https://idp.example.test", "0c021600-0000-4000-8000-0000000000b2"
	for name, resolve := range map[string]func(auth.Claims) (string, []string, error){
		"the NameID maps to no tenant":        func(auth.Claims) (string, []string, error) { return "", nil, errors.New("no tenant") },
		"the NameID maps to a default tenant": func(auth.Claims) (string, []string, error) { return testTenant, nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			cfg, sessions := authConfig()
			cfg.SAMLEnabled, cfg.SAMLSingleLogout = true, true
			cfg.VerifySAMLLogoutResponse = func(*http.Request, string) error { return nil }
			cfg.ResolveSAMLTenant = resolve
			logout := auth.SAMLLogoutRequest{ID: "id-1", Issuer: idp, NameID: "nameid-7f3a", IssueInstant: time.Now().UTC().Add(time.Minute)}
			cfg.VerifySAMLLogoutRequest = func(*http.Request) (auth.SAMLLogoutRequest, error) { return logout, nil }
			h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
			mint := func(subject, tenant, issuer, nameID string) string {
				t.Helper()
				tok, err := sessions.IssueSAMLContext(t.Context(), subject, tenant, "u@example.test", []string{"viewer"},
					auth.SAMLSessionBinding{Issuer: issuer, NameID: nameID, SessionIndex: "idx-1"})
				if err != nil {
					t.Fatal(err)
				}
				return tok
			}
			// The subject is an attribute value and the tenant came from a claim.
			mapped := mint("employee-4411", otherTenant, idp, "nameid-7f3a")
			sameNameOtherIdP := mint("employee-4411", otherTenant, "https://another-idp.example.test", "nameid-7f3a")
			otherPerson := mint("employee-9000", otherTenant, idp, "nameid-0000")
			send := func() int {
				req := httptest.NewRequest(http.MethodPost, "/auth/saml/slo", strings.NewReader(url.Values{"SAMLRequest": {"m"}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				return rec.Code
			}
			if code := send(); code >= 400 {
				t.Fatalf("logout request = %d", code)
			}
			if _, err := sessions.VerifyContext(t.Context(), mapped); err == nil {
				t.Fatal("the session of the named person is still valid")
			}
			for name, tok := range map[string]string{"another IdP's session": sameNameOtherIdP, "another person's session": otherPerson} {
				if _, err := sessions.VerifyContext(t.Context(), tok); err != nil {
					t.Fatalf("%s was ended: %v", name, err)
				}
			}
			// A name nothing is on record for.
			logout = auth.SAMLLogoutRequest{ID: "id-2", Issuer: idp, NameID: "nameid-unknown", IssueInstant: time.Now().UTC().Add(time.Minute)}
			code := send()
			if mapsNowhere := strings.Contains(name, "no tenant"); mapsNowhere && code != http.StatusForbidden {
				t.Fatalf("a logout for an unknown name that maps to no tenant = %d, want 403", code)
			}
		})
	}
}
