// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Without a license no service is attached: every way into the ServiceNow sync
// says what it needs and that the free export stays.
func TestCMDBSyncRoutesRefuseWithoutALicense(t *testing.T) {
	a := &API{}
	routes := a.cmdbSyncRoutes()
	if len(routes) != 12 {
		t.Fatalf("routes = %d", len(routes))
	}
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		rt.handler(rec, httptest.NewRequest(rt.method, rt.path, nil))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "needs an Enterprise license") {
			t.Errorf("%s: %d %s", rt.opID, rec.Code, rec.Body.String())
		}
		if ready, why := a.runtimeRouteAvailability(rt, ""); ready || why != CMDBSyncUnlicensed {
			t.Errorf("%s: available = %v, %q", rt.opID, ready, why)
		}
	}
}
