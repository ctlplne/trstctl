// SPDX-License-Identifier: BUSL-1.1

package awsiamkeys

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// N0160: a ListUsers that keeps answering truncated with the same marker ends
// in an error after one repeat.
func TestN0160RepeatedMarkerEndsListUsers(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`<ListUsersResponse><ListUsersResult><IsTruncated>true</IsTruncated><Marker>same</Marker></ListUsersResult></ListUsersResponse>`))
	}))
	t.Cleanup(srv.Close)
	r, err := New(Config{Endpoint: srv.URL, AccessKeyID: "AKIAN0160", SecretAccessKey: "s", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Keys(t.Context()); err == nil || !strings.Contains(err.Error(), "bounds") {
		t.Fatalf("Keys = %v", err)
	}
	if calls > 3 {
		t.Fatalf("%d ListUsers calls", calls)
	}
}
