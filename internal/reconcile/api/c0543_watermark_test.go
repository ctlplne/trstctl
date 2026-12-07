// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	coreapi "trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/editionseam"
	reconcileapi "trstctl.com/trstctl/internal/reconcile/api"
	"trstctl.com/trstctl/internal/reconcile/rounds"
	"trstctl.com/trstctl/internal/tenantview"
)

type watermarkDrift map[string]uint64

func (d watermarkDrift) SnapshotForTenant(tenantID string) rounds.DriftSnapshot {
	return rounds.DriftSnapshot{ReplayWatermark: d[tenantID]}
}

// C0543: the replay watermark is the last event sequence a tenant's projection
// consumed, a position in the stream every tenant shares. The route shows the
// tenant's own form of it; two readings far apart do not show their distance.
func TestC0543AgreementReplayWatermarkIsMaskedPerTenant(t *testing.T) {
	const tenantA, tenantB = "tenant-a", "tenant-b"
	drift := watermarkDrift{tenantA: 41, tenantB: 41}
	opts, err := reconcileapi.NewAPIOptionsFactory(drift, map[string]int{tenantA: 1, tenantB: 1}, nil)(editionseam.LicensedAPIOptionsDeps{})
	if err != nil {
		t.Fatal(err)
	}
	opts = append(opts, coreapi.WithInsecureHeaderResolver(), coreapi.WithRoles(authz.Role{Name: "reader", Permissions: []authz.Permission{authz.CertsRead}}))
	h := coreapi.New(nil, nil, nil, opts...)
	read := func(tenant string) uint64 {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/reconcile/agreement", nil)
		req.Header.Set("X-Tenant-ID", tenant)
		req.Header.Set("X-Subject", "reader")
		req.Header.Set("X-Roles", "reader")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var report reconcileapi.AgreementReport
		if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		return report.ReplayWatermark
	}
	near := read(tenantA)
	drift[tenantA] = 9_000_041 // the stream moved on, mostly other tenants' events
	far := read(tenantA)
	if near == 41 || far == 9_000_041 || near == 0 || far == 0 {
		t.Fatalf("watermark shows %d and %d for positions 41 and 9000041", near, far)
	}
	if d := int64(far) - int64(near); d == 9_000_000 || d == -9_000_000 { // #nosec G115 -- test values are small positive sequence numbers chosen by the test (CWE-190)
		t.Fatal("the distance between readings shows through")
	}
	if back, ok := tenantview.Unmask(tenantA, tenantview.StreamPosition, near); !ok || back != 41 {
		t.Fatalf("watermark does not lead back: %d %v", back, ok)
	}
	if read(tenantB) == near {
		t.Fatal("two tenants see the same watermark for the same position")
	}
	drift[tenantA] = 0
	if read(tenantA) != 0 {
		t.Fatal("a cold projection gained a watermark")
	}
}
