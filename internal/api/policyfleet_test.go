// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Without a license no service is attached: every way into central policy says
// what it needs and that the change sets of one installation stay free.
func TestPolicyFleetRoutesRefuseWithoutALicense(t *testing.T) {
	a := &API{}
	routes := a.policyFleetRoutes()
	if len(routes) != 30 {
		t.Fatalf("routes = %d", len(routes))
	}
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		rt.handler(rec, httptest.NewRequest(rt.method, rt.path, nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "needs an Enterprise license") {
			t.Errorf("%s: %d %s", rt.opID, rec.Code, rec.Body.String())
		}
		if ready, why := a.runtimeRouteAvailability(rt, ""); ready || why != PolicyFleetUnlicensed {
			t.Errorf("%s: available = %v, %q", rt.opID, ready, why)
		}
	}
}
