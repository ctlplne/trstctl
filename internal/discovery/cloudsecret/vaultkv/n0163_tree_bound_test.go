// SPDX-License-Identifier: BUSL-1.1

package vaultkv_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/discovery/cloudcert"
	"trstctl.com/trstctl/internal/discovery/cloudsecret/vaultkv"
)

// N0163: a key tree that never ends (every listing holds another directory)
// stops at a depth bound instead of recursing until the delivery deadline.
func TestN0163EndlessKeyTreeIsBounded(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"data":{"keys":["d/"]}}`))
	}))
	defer srv.Close()
	e, err := vaultkv.New(vaultkv.Config{VaultURL: srv.URL, Mount: "secret", PathPrefix: "p",
		Token: cloudcert.StaticToken("vault-token"), HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Enumerate(context.Background()); err == nil || !strings.Contains(err.Error(), "narrow the path prefix") {
		t.Fatalf("Enumerate = %v", err)
	}
	if calls > 40 {
		t.Fatalf("%d list calls for a bounded tree", calls)
	}
}
