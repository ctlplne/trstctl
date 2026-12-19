// SPDX-License-Identifier: BUSL-1.1

package gcpcm_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/connector"
)

// A 2xx response describes the operation. Only its result describes the change.
func TestDeploymentRejectsOperationFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		poll   bool
		result string
	}{
		{"immediate", false, `{"name":"operations/123","done":true,"error":{"code":7,"message":"sensitive-example"}}`},
		{"polled", true, `{"name":"operations/123","done":true,"error":{"code":7,"message":"sensitive-example"}}`},
		{"failed-without-name", false, `{"done":true,"error":{}}`},
		{"unfinished-without-name", true, `{"done":false}`},
		{"empty-body", false, ""},
		{"different-job", true, `{"name":"operations/124","done":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n == 1 && tc.poll {
					_, _ = io.WriteString(w, `{"name":"operations/123"}`)
					return
				}
				if n > 1 && (r.Method != http.MethodGet || r.URL.Path != "/v1/operations/123") {
					t.Error("unexpected operation poll")
				}
				_, _ = io.WriteString(w, tc.result)
			}))
			defer s.Close()
			c := newConn(s.URL)
			_, err := connector.Run(context.Background(), c, connector.NewHTTPOps(s.Client()), connector.NewDeployment(certID, sampleCert, sampleKey))
			want := int32(1)
			if tc.poll {
				want++
			}
			if calls.Load() != want || err == nil {
				t.Fatalf("calls=%d, want %d and an operation failure, got %v", calls.Load(), want, err)
			}
			if strings.Contains(err.Error(), "sensitive-example") {
				t.Error("operation detail was disclosed")
			}
		})
	}
}
