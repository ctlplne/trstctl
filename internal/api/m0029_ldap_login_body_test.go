// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// TestM0029LDAPLoginBodyMustBeOneJSONValue proves a cross-site form body (not
// declared JSON, or JSON followed by more data) is refused before sign-in.
func TestM0029LDAPLoginBodyMustBeOneJSONValue(t *testing.T) {
	const body = `{"username":"alice","password":"pw"}`
	try := func(contentType, payload string) error {
		r := httptest.NewRequest("POST", "/auth/ldap/login", strings.NewReader(payload))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		var req ldapLoginRequest
		err := decodeLDAPAuthBody(httptest.NewRecorder(), r, &req)
		req.Password.wipe()
		return err
	}
	if err := try("application/json; charset=utf-8", body); err != nil {
		t.Fatalf("a JSON login was refused: %v", err)
	}
	for name, c := range map[string][2]string{
		"text/plain form": {"text/plain", body},
		"no content type": {"", body},
		"trailing data":   {"application/json", body + `=`},
		"second value":    {"application/json", body + body},
	} {
		if try(c[0], c[1]) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// TestM0029SAMLACSRefusesNonFormBody proves a SAML ACS POST that is not a
// urlencoded form (a cross-site text/plain form) never reaches verification.
func TestM0029SAMLACSRefusesNonFormBody(t *testing.T) {
	if !isSAMLFormContentType("application/x-www-form-urlencoded; charset=UTF-8") {
		t.Fatal("a urlencoded form was refused")
	}
	for _, ct := range []string{"", "text/plain", "application/json", "multipart/form-data; boundary=x"} {
		if isSAMLFormContentType(ct) {
			t.Errorf("content type %q was accepted", ct)
		}
	}
}
