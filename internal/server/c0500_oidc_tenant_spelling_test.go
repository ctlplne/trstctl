// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// C0500: only the canonical tenant spelling is published, and a spelling that
// the exchange lookup cannot resolve never reaches a nil dereference.
func TestC0500OIDCIssuerCanonicalTenantOnly(t *testing.T) {
	const tenant = "0a1b2c3d-1111-4222-8333-444455556666"
	ex := &workloadExchange{tenantID: tenant, trustDomain: "t.example"}
	s := &Server{protocols: &servedProtocols{spiffe: &spiffeProtocol{
		trustDomain: "example", oidcIssuerBase: "https://id.example",
		exchanges: map[string]*workloadExchange{tenant: ex},
	}}}
	if _, ok := s.publishedOIDCIssuer(context.Background(), tenant); !ok {
		t.Fatal("canonical tenant should be published")
	}
	for _, raw := range []string{
		"0A1B2C3D-1111-4222-8333-444455556666",
		"0a1b2c3d111142228333444455556666",
		"{0a1b2c3d-1111-4222-8333-444455556666}",
		"urn:uuid:0a1b2c3d-1111-4222-8333-444455556666",
	} {
		if _, ok := s.publishedOIDCIssuer(context.Background(), raw); ok {
			t.Fatalf("non-canonical spelling %q was published", raw)
		}
		mux := http.NewServeMux()
		mux.Handle("GET /oidc/{tenant}/jwks.json", s.oidcIssuerJWKSHandler())
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oidc/"+raw+"/jwks.json", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%q: status %d, want 404", raw, rec.Code)
		}
	}
}
