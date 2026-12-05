// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/auth"
)

// C0448: every browser sign-in is issued through one function, so a subject in
// the control plane's own namespace gets no session whichever source verified
// it (LDAP, Kerberos and NTLM take the directory's name as it is).
func TestC0448NoSessionForAReservedSignInSubject(t *testing.T) {
	a := &API{}
	for _, method := range []string{"ldap", "kerberos", "ntlm", "saml", "oidc"} {
		rec := httptest.NewRecorder()
		a.issueLoginSession(rec, httptest.NewRequest(http.MethodPost, "/auth/"+method+"/login", nil),
			auth.Claims{Subject: "trstctl:pam-auto-approval", Issuer: "corp.example", Method: method}, "t1", []string{"admin"})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "reserved") {
			t.Errorf("%s sign-in with a reserved subject = %d %s", method, rec.Code, rec.Body.String())
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s sign-in with a reserved subject set a cookie", method)
		}
	}
}
