// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A partial API without the service must report an unavailable dependency.
func TestCMDBSyncRoutesReportMissingService(t *testing.T) {
	a := &API{}
	routes := a.cmdbSyncRoutes()
	if len(routes) != 12 {
		t.Fatalf("routes = %d", len(routes))
	}
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		rt.handler(rec, httptest.NewRequest(rt.method, rt.path, nil))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), CMDBSyncUnavailable) {
			t.Errorf("%s: %d %s", rt.opID, rec.Code, rec.Body.String())
		}
		if ready, why := a.runtimeRouteAvailability(rt, ""); ready || why != CMDBSyncUnavailable {
			t.Errorf("%s: available = %v, %q", rt.opID, ready, why)
		}
	}
}
