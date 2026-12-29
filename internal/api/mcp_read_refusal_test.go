// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEvidenceReadRefusalCannotServeActiveContent(t *testing.T) {
	for _, tc := range []struct{ source, want string }{
		{"application/problem+json", "application/problem+json"},
		{"application/json; charset=utf-8", "application/json"},
		{"text/html", "text/plain; charset=utf-8"},
		{"image/svg+xml", "text/plain; charset=utf-8"},
		{"", "text/plain; charset=utf-8"},
	} {
		w := httptest.NewRecorder()
		refusal := mcpReadError{status: http.StatusTooManyRequests,
			header: http.Header{"Content-Type": {tc.source}, "Retry-After": {"60"}},
			body:   []byte(`{"detail":"<b>test</b>"}`)}
		refusal.write(w)
		h := w.Header()
		if w.Code != refusal.status || w.Body.String() != string(refusal.body) || h.Get("Content-Type") != tc.want ||
			len(h.Values("Content-Type")) != 1 || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Retry-After") != "60" {
			t.Fatalf("unexpected refusal %d %v %q", w.Code, h, w.Body)
		}
	}
}

func TestCachedResponseTypeCannotSelectHTML(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", "application/json"},
		{"application/problem+json", "application/problem+json"},
		{"text/html", ""},
		{"image/svg+xml", ""},
		{"application/json\r\nContent-Type: text/html", ""},
	} {
		w := httptest.NewRecorder()
		err := writeCachedResponseContentType(w, tc.input)
		if (err != nil) != (tc.want == "") || w.Header().Get("Content-Type") != tc.want {
			t.Errorf("cached type %q produced %q and error %v", tc.input, w.Header().Get("Content-Type"), err)
		}
	}
}
