// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/bulkhead"
)

// One address holds only a few of the download places, however many it asks
// for, so another address still gets its build.
func TestOneAddressCannotHoldEveryAgentDownload(t *testing.T) {
	set := bulkhead.Default()
	t.Cleanup(set.Close)
	held, release := make(chan struct{}, 64), make(chan struct{})
	handler := agentDownloads(set, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Slow") != "" {
			held <- struct{}{}
			<-release
		}
	}))
	get := func(address string, slow bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/agent-releases/v1/agent", nil)
		r.RemoteAddr = address
		if slow {
			r.Header.Set("X-Slow", "1")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for range downloadPlacesPerAddress {
		go get("203.0.113.7:4000", true)
		<-held
	}
	defer close(release)
	for range 40 {
		w := get("203.0.113.7:4001", true)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != downloadRetryAfter {
			t.Fatalf("one address asked past its places: %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
		}
	}
	if w := get("198.51.100.9:4000", false); w.Code != http.StatusOK {
		t.Fatalf("another address: %d %s", w.Code, w.Body)
	}
}
