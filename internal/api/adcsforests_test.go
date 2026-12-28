// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Without a license no service is attached: every way into the migration across
// forests says what it needs and that one forest stays free.
func TestADCSForestRoutesRefuseWithoutALicense(t *testing.T) {
	a := &API{}
	routes := a.adcsForestsRoutes()
	if len(routes) != 20 {
		t.Fatalf("routes = %d", len(routes))
	}
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		rt.handler(rec, httptest.NewRequest(rt.method, rt.path, nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "needs an Enterprise license") {
			t.Errorf("%s: %d %s", rt.opID, rec.Code, rec.Body.String())
		}
		if ready, why := a.runtimeRouteAvailability(rt, ""); ready || why != ADCSForestsUnlicensed {
			t.Errorf("%s: available = %v, %q", rt.opID, ready, why)
		}
	}
}
