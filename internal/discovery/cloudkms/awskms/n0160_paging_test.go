// SPDX-License-Identifier: BUSL-1.1

package awskms

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// N0160: a ListKeys that answers truncated with no keys and a repeating
// marker ends in an error instead of looping.
func TestN0160EmptyTruncatedPagesEndListKeys(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"Keys":[],"Truncated":true,"NextMarker":"same"}`))
	}))
	t.Cleanup(srv.Close)
	r, err := New(Config{Region: "us-east-1", Endpoint: srv.URL, AccessKeyID: "AKIAN0160", SecretAccessKey: "s", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Keys(t.Context()); err == nil || !strings.Contains(err.Error(), "bounds") {
		t.Fatalf("Keys = %v", err)
	}
	if calls > 3 {
		t.Fatalf("%d ListKeys calls", calls)
	}
}
