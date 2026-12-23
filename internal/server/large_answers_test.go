// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLargeAnswersAreCompressedAndSecretsAreNot(t *testing.T) {
	large := `{"items":"` + strings.Repeat("host.example.test ", largeAnswer/10) + `"}`
	answer := func(status int, contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	jsonAnswer := answer(http.StatusOK, "application/json", large)
	for _, tc := range []struct {
		name, method, path, accept, ranges string
		handler                            http.HandlerFunc
		zipped                             bool
	}{
		{name: "large list", accept: "gzip, deflate, br", handler: jsonAnswer, zipped: true},
		{name: "weighted", accept: "br;q=1.0, GZIP; q=0.5", handler: jsonAnswer, zipped: true},
		{name: "asset", path: "/assets/index-abcdefgh.js", accept: "gzip", zipped: true, handler: func(w http.ResponseWriter, r *http.Request) {
			http.ServeContent(w, r, "index.js", time.Time{}, strings.NewReader(large))
		}},
		{name: "part of an asset", path: "/assets/index-abcdefgh.js", accept: "gzip", ranges: "bytes=0-9", handler: func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, large)
		}},
		{name: "large list in small pieces", accept: "gzip", zipped: true, handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			for part := range strings.SplitSeq(large, " ") {
				_, _ = io.WriteString(w, part+" ")
			}
		}},
		{name: "small list in pieces", accept: "gzip", handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			for range 3 {
				_, _ = io.WriteString(w, `{"items":[]}`)
			}
		}},
		{name: "small list", accept: "gzip", handler: answer(http.StatusOK, "application/json", `{"items":[]}`)},
		{name: "client without gzip", accept: "br", handler: jsonAnswer},
		{name: "client that refuses gzip", accept: "gzip;q=0", handler: jsonAnswer},
		{name: "no header", handler: jsonAnswer},
		{name: "refusal", accept: "gzip", handler: answer(http.StatusConflict, "application/json", large)},
		{name: "archive", accept: "gzip", handler: answer(http.StatusOK, "application/zip", large)},
		{name: "write", method: http.MethodPost, accept: "gzip", handler: jsonAnswer},
		{name: "secret", path: "/api/v1/secrets/store/database", accept: "gzip", handler: jsonAnswer},
		{name: "encryption as a service", path: "/api/v1/transit/keys", accept: "gzip", handler: jsonAnswer},
		{name: "access secret", path: "/api/v1/access/checkouts/1", accept: "gzip", handler: jsonAnswer},
		{name: "secret in the other API", path: "/v1/secret/data/database", accept: "gzip", handler: jsonAnswer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			plain := httptest.NewRecorder()
			request := func() *http.Request {
				method, path := tc.method, tc.path
				if method == "" {
					method = http.MethodGet
				}
				if path == "" {
					path = "/api/v1/identities"
				}
				r := httptest.NewRequest(method, path, nil)
				if tc.accept != "" {
					r.Header.Set("Accept-Encoding", tc.accept)
				}
				if tc.ranges != "" {
					r.Header.Set("Range", tc.ranges)
				}
				return r
			}
			tc.handler(plain, request())
			got := httptest.NewRecorder()
			compressLargeAnswers(tc.handler).ServeHTTP(got, request())
			if got.Code != plain.Code || got.Header().Get("Content-Type") != plain.Header().Get("Content-Type") {
				t.Errorf("the answer is %d %q; without compression it is %d %q", got.Code, got.Header().Get("Content-Type"), plain.Code, plain.Header().Get("Content-Type"))
			}
			if zipped := got.Header().Get("Content-Encoding") == "gzip"; zipped != tc.zipped {
				t.Fatalf("compressed = %v; want %v", zipped, tc.zipped)
			}
			if !tc.zipped {
				if got.Body.String() != plain.Body.String() {
					t.Error("the body changed although it is not compressed")
				}
				return
			}
			if got.Header().Get("Content-Length") != "" || got.Header().Get("Vary") != "Accept-Encoding" || got.Body.Len() > len(large)/10 {
				t.Errorf("headers %v, %d of %d bytes", got.Header(), got.Body.Len(), len(large))
			}
			reader, err := gzip.NewReader(got.Body)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(&body, reader); err != nil || body.String() != plain.Body.String() { // #nosec G110 -- decompresses the test's own body (CWE-409)
				t.Errorf("the body does not decompress to the original: %v", err)
			}
		})
	}
	t.Run("no body", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/identities", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		got := httptest.NewRecorder()
		compressLargeAnswers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(got, r)
		if got.Code != http.StatusNoContent {
			t.Errorf("an answer without a body is %d; want 204", got.Code)
		}
	})
}
