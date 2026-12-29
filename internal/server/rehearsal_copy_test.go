// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRehearsalCopyRefusesChanges(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/api/v1/certificates", http.StatusNoContent},
		{http.MethodPost, "/auth/local/login", http.StatusNoContent},
		{http.MethodPost, "/auth/logout", http.StatusNoContent},
		{http.MethodPost, "/auth/ldap/password", http.StatusForbidden},
		{http.MethodPost, "/auth/local/reset", http.StatusForbidden},
		{http.MethodPost, "/auth/local/invitations/accept", http.StatusForbidden},
		{http.MethodPost, "/ocsp/issuer", http.StatusNoContent},
		{http.MethodPost, "/api/v1/identities", http.StatusForbidden},
		{http.MethodDelete, "/api/v1/secrets/store/a", http.StatusForbidden},
		{http.MethodPost, "/enroll/bootstrap", http.StatusForbidden},
		{http.MethodPost, "/auth/../api/v1/owners", http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		wrapRehearsalCopy(next, true).ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		rec = httptest.NewRecorder()
		wrapRehearsalCopy(next, false).ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusNoContent {
			t.Errorf("an ordinary installation refused %s %s", tc.method, tc.path)
		}
	}
}
