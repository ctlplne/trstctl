// SPDX-License-Identifier: BUSL-1.1
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

type n0188Resolver struct{ tenants []string }

func (r *n0188Resolver) ResolveAttestedPrincipal(_ context.Context, tenantID string, _ []byte) (AttestedPrincipal, error) {
	r.tenants = append(r.tenants, tenantID)
	return AttestedPrincipal{Subject: "github:acme/payments", Method: "github_oidc"}, nil
}

// TestN0188AttestedBearerTenantIsCanonical: whatever spelling of its tenant a
// workload sends, the principal carries the canonical one, and a header in
// another spelling of the same tenant still matches it.
func TestN0188AttestedBearerTenantIsCanonical(t *testing.T) {
	const canonical = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
	resolver := &n0188Resolver{}
	a := &API{attestationPrincipals: resolver}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/workloads/attested-issuance", nil)
	r.Header.Set("X-Tenant-ID", strings.ToUpper(canonical))
	principal, err := a.resolveAttestationBearer(r, []byte("proof"))
	if err != nil {
		t.Fatal(err)
	}
	if principal.TenantID != canonical || len(resolver.tenants) != 1 || resolver.tenants[0] != canonical {
		t.Fatalf("principal tenant %q, resolver saw %v; want the canonical spelling", principal.TenantID, resolver.tenants)
	}
	if !tenantHeaderMatchesPrincipal(r, principal) {
		t.Fatal("another spelling of the same tenant no longer matches its principal")
	}
	r.Header.Set("X-Tenant-ID", "not-a-uuid")
	if _, err := a.resolveAttestationBearer(r, []byte("proof")); err == nil {
		t.Fatal("a tenant header that is not a UUID was accepted")
	}
	other := authz.Principal{TenantID: "bbbbbbbb-1111-4111-8111-bbbbbbbbbbbb"}
	r.Header.Set("X-Tenant-ID", canonical)
	if tenantHeaderMatchesPrincipal(r, other) {
		t.Fatal("a header naming another tenant matched")
	}
}
