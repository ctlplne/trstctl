// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestC0301SensitiveResponseRoutesAreNoStore proves every route that can return
// a secret value answers with Cache-Control: no-store, even when it refuses the
// caller, so the browser HTTP cache never keeps a cookie-authenticated read.
func TestC0301SensitiveResponseRoutesAreNoStore(t *testing.T) {
	api := New(nil, nil, nil)
	checked := 0
	for _, rt := range api.routes() {
		if !rt.sensitiveResponse || rt.method == "" {
			continue
		}
		path := rt.path
		for strings.Contains(path, "{") {
			i := strings.Index(path, "{")
			j := strings.Index(path, "}")
			path = path[:i] + "11111111-1111-1111-1111-111111111111" + path[j+1:]
		}
		req := httptest.NewRequest(rt.method, path, nil)
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		if rec.Code == http.StatusNotFound && rec.Header().Get("Cache-Control") == "" {
			continue
		}
		checked++
		if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
			t.Errorf("%s %s: Cache-Control %q, want no-store", rt.method, rt.path, got)
		}
	}
	if checked == 0 {
		t.Fatal("no sensitive route was exercised")
	}
	for _, p := range []string{"/v1/secret/data/app", "/api/v1/secrets/store/app"} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
			t.Errorf("GET %s: Cache-Control %q, want no-store", p, got)
		}
	}
}
