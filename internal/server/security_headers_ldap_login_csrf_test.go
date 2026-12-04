// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestM0029DirectoryLoginRefusesCrossSiteForms: a cross-site form must not sign
// a browser into the attacker's directory account.
func TestM0029DirectoryLoginRefusesCrossSiteForms(t *testing.T) {
	reached := 0
	h := securityHeadersMiddleware(SecurityHeaders{AllowedOrigins: []string{"https://console.example"}},
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached++; w.WriteHeader(http.StatusNoContent) }))
	do := func(method, path string, headers map[string]string) int {
		r := httptest.NewRequest(method, "https://trstctl.example"+path, strings.NewReader(`{}`))
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for name, headers := range map[string]map[string]string{
		"cross-site fetch metadata": {"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
		"foreign origin":            {"Origin": "https://evil.example"},
		"null origin":               {"Origin": "null"},
	} {
		if got := do(http.MethodPost, "/auth/ldap/login", headers); got != http.StatusForbidden {
			t.Errorf("%s: HTTP %d, want 403", name, got)
		}
	}
	if reached != 0 {
		t.Fatalf("the handler ran %d times for refused requests", reached)
	}
	for name, headers := range map[string]map[string]string{
		"a command-line client":  {},
		"the same origin":        {"Sec-Fetch-Site": "same-origin", "Origin": "https://trstctl.example"},
		"an allow-listed origin": {"Origin": "https://console.example"},
	} {
		if got := do(http.MethodPost, "/auth/ldap/login", headers); got != http.StatusNoContent {
			t.Errorf("%s: HTTP %d, want it served", name, got)
		}
	}
	if got := do(http.MethodPost, "/auth/saml/acs", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://idp.example"}); got != http.StatusNoContent {
		t.Errorf("a SAML assertion post from the identity provider: HTTP %d, want it served", got)
	}
}
