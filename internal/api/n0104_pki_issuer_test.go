// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// N0104: the PKI secret routes also need certs:issue; a principal without it is
// refused before the route does any work.
func TestN0104PKISecretNeedsCertsIssue(t *testing.T) {
	a := New(nil, nil, nil, WithInsecureHeaderResolver())
	const tenant = "11111111-1111-1111-1111-111111111111"
	for _, c := range []struct {
		role string
		want bool
	}{{"viewer", false}, {"ra-officer", false}, {"agent", false}, {"operator", true}, {"admin", true}} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/pki", nil)
		req.Header.Set("X-Tenant-ID", tenant)
		req.Header.Set("X-Roles", c.role)
		rec := httptest.NewRecorder()
		if got := a.requirePKISecretIssuer(rec, req); got != c.want {
			t.Fatalf("role %s: allowed = %v, want %v", c.role, got, c.want)
		}
		if !c.want && rec.Code != http.StatusForbidden {
			t.Fatalf("role %s: status %d, want 403", c.role, rec.Code)
		}
	}
}
