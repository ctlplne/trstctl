// SPDX-License-Identifier: BUSL-1.1

package enrollproxy_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/agent/enrollproxy"
)

func TestRelayRefusesRenderableTypesAndSetsNosniff(t *testing.T) {
	for contentType, want := range map[string]int{
		"text/html":        http.StatusBadGateway,
		"image/svg+xml":    http.StatusBadGateway,
		"application/json": http.StatusOK,
		"application/pkcs7-mime; smime-type=certs-only": http.StatusOK,
		"": http.StatusOK,
	} {
		up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			}
			if contentType != "" {
				_, _ = w.Write([]byte("<script>alert(1)</script>"))
			}
		}))
		p, err := enrollproxy.New(up.URL, up.Client())
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://relay.local/directory", nil))
		up.Close()
		if rec.Code != want {
			t.Errorf("%q: status %d, want %d", contentType, rec.Code, want)
		}
		if rec.Code == http.StatusOK && rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%q: nosniff missing", contentType)
		}
	}
}
