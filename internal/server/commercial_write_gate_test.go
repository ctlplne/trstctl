// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestC0431WriteGateHandlerRefusesOnlyWhileReadOnly(t *testing.T) {
	writable := false
	h := wrapCommercialWriteGates(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), []CommercialWriteGate{{Prefixes: []string{"/scim/v2"}, Writable: func() bool { return writable }}})
	do := func(method, path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec.Code
	}
	if got := do(http.MethodPost, "/scim/v2/Users"); got != http.StatusForbidden {
		t.Fatalf("read-only POST = %d, want 403", got)
	}
	if got := do(http.MethodGet, "/scim/v2/Users"); got != http.StatusNoContent {
		t.Fatalf("read-only GET = %d, want pass-through", got)
	}
	writable = true
	if got := do(http.MethodPost, "/scim/v2/Users"); got != http.StatusNoContent {
		t.Fatalf("writable POST = %d, want pass-through", got)
	}
}
