// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Only an interactive browser may change this policy. Reject both supported
// token transports before consulting the durable response recorder.
func TestLocalSigninPolicyRejectsTokenTransportsBeforeReplay(t *testing.T) {
	for _, header := range []string{"Authorization", "X-Vault-Token"} {
		t.Run(header, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/api/v1/tenant/local-signin", nil)
			req.Header.Set(header, "fixture")
			w := httptest.NewRecorder()
			new(API).putLocalSigninPolicy(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("policy endpoint returned %d, want a browser-session refusal", w.Code)
			}
		})
	}
}
