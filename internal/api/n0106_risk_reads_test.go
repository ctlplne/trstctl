// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// N0106: the risk reports need the inventory read permissions they draw on.
func TestN0106RiskReportsNeedInventoryReads(t *testing.T) {
	a := New(nil, nil, nil, WithInsecureHeaderResolver())
	const tenant = "11111111-1111-1111-1111-111111111111"
	req := func(role string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/risk/contextual-priorities", nil)
		r.Header.Set("X-Tenant-ID", tenant)
		r.Header.Set("X-Roles", role)
		return r
	}
	// agent holds none of the inventory reads.
	rec := httptest.NewRecorder()
	if a.requireRiskInventoryReads(rec, req("agent"), authz.CertsRead, authz.IdentitiesRead, authz.DiscoveryRead, authz.AccessRead) || rec.Code != http.StatusForbidden {
		t.Fatalf("a role without inventory reads passed: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	if !a.requireRiskInventoryReads(rec, req("viewer"), authz.CertsRead, authz.IdentitiesRead, authz.DiscoveryRead, authz.AccessRead) {
		t.Fatalf("viewer was refused: %d %s", rec.Code, rec.Body.String())
	}
}

// TestN0106CBOMAssetsNeedDiscoveryRead proves the CBOM asset list is held to
// discovery:read as well as risk:read.
func TestN0106CBOMAssetsNeedDiscoveryRead(t *testing.T) {
	a := New(nil, nil, nil, WithInsecureHeaderResolver())
	r := httptest.NewRequest(http.MethodGet, "/api/v1/cbom/assets", nil)
	r.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
	r.Header.Set("X-Roles", "agent")
	rec := httptest.NewRecorder()
	a.listCBOMAssets(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a role without discovery:read got %d, want 403", rec.Code)
	}
}
