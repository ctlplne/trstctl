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
		var req struct {
			Username string         `json:"username"`
			Password SignInPassword `json:"password"`
		}
		err := DecodeSignInBody(httptest.NewRecorder(), r, &req)
		req.Password.Wipe()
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
