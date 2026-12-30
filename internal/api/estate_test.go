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

// A partial API without the service must report an unavailable dependency.
func TestEstateRoutesReportMissingService(t *testing.T) {
	a := New(nil, nil, nil)
	routes := a.estateRoutes()
	if len(routes) != 22 {
		t.Fatalf("%d estate routes", len(routes))
	}
	admin := authz.Principal{TenantID: "t", Subject: "admin", Grants: []authz.Grant{{
		Role: authz.BuiltinRoles()["admin"], Scope: authz.Scope{TenantID: "t"}}}}
	for _, rt := range routes {
		req := httptest.NewRequest(rt.method, "/", nil)
		req = req.WithContext(context.WithValue(req.Context(), principalCtxKey, admin))
		rec := httptest.NewRecorder()
		rt.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), EstateUnavailable) {
			t.Errorf("%s = %d %s", rt.opID, rec.Code, rec.Body.String())
		}
		if ready, why := a.runtimeRouteAvailability(rt, "t"); ready || why != EstateUnavailable {
			t.Errorf("%s availability = %v %q", rt.opID, ready, why)
		}
	}
}
