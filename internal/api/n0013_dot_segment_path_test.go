// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestN0013APIRefusesDotSegmentPaths proves a dot-segment path under /api/ is
// answered 400 instead of the mux's redirect to the cleaned route.
func TestN0013APIRefusesDotSegmentPaths(t *testing.T) {
	h := New(nil, nil, nil, WithInsecureHeaderResolver())
	for _, path := range []string{
		"/api/v1/secrets/store/../../identities/abc",
		"/api/v1/secrets/store/a/./b",
		"/api/v1/secrets/store/a/..",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d, want 400 (no redirect)", path, rec.Code)
		}
	}
	if pathHasDotSegment("/api/v1/secrets/store/a.b/..c/.d") {
		t.Error("names that merely contain dots were treated as dot segments")
	}
}
